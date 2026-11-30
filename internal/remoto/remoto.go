// Pacote remoto: acesso remoto à estação (módulo do Central). O serviço do agente recebe o comando
// assinado remoto.iniciar e abre um AUXILIAR na sessão do usuário (o serviço roda na sessão 0, sem
// tela). O auxiliar pede consentimento, conecta no Central (/v1/remoto/<sessão>, certificado da
// estação), manda a tela em blocos JPEG — só os que mudaram — e aplica mouse e teclado do técnico.
// O Central só repassa para o navegador. Enquanto dura, o usuário vê um aviso e pode encerrar.
//
// Protocolo (estação → navegador, binário):
//
//	[1][x u16][y u16][l u16][a u16][jpeg]  bloco da tela
//	[2]                                    fim do quadro (o navegador responde {"t":"a"})
//	[3][largura u16][altura u16]           tamanho da tela (no início e quando muda)
//
// navegador → estação (JSON): {"t":"m","x","y"} mouse; {"t":"b","b":0|1|2,"d":bool} botão;
// {"t":"w","d":n} roda; {"t":"k","c":"KeyA","d":bool} tecla (código físico); {"t":"a"} quadro recebido;
// {"t":"q"} pedir quadro inteiro; {"t":"txt","s":"..."} digitar um texto (independe do layout). Texto da estação: {"tipo":"ola"|"recusado"|"fim",...}.
package remoto

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"image"
	"image/jpeg"
	"sync"
	"time"
)

const (
	Bloco         = 64
	QualidadeJPEG = 60
	IntervaloMin  = 66 * time.Millisecond // até ~15 quadros por segundo
	EsperaConfirm = 10 * time.Second      // link lento: não empilhar quadros que o navegador ainda não desenhou
	FalhaCaptura  = 20 * time.Second      // UAC, Ctrl+Alt+Del e troca de usuário: a captura falha por instantes
	DuracaoMax    = 4 * time.Hour
	MaxTexto      = 2000
)

// Tela captura a área de trabalho inteira (todos os monitores)
type Tela interface {
	Capturar() (*image.RGBA, error)
}

// Entrada aplica mouse e teclado (coordenadas na imagem capturada)
type Entrada interface {
	Mover(x, y int)
	Botao(b int, desce bool)
	Roda(d int)
	Tecla(codigo string, desce bool)
	Texto(s string)
}

// Conexao com o Central (WebSocket)
type Conexao interface {
	Ler() ([]byte, error)
	Texto(b []byte) error
	Binario(b []byte) error
	Fechar()
}

type Evento struct {
	T string `json:"t"`
	X int    `json:"x"`
	Y int    `json:"y"`
	B int    `json:"b"`
	D any    `json:"d"`
	C string `json:"c"`
	S string `json:"s"`
}

func (e Evento) desce() bool { b, _ := e.D.(bool); return b }
func (e Evento) num() int {
	if f, ok := e.D.(float64); ok {
		return int(f)
	}
	return 0
}

// ErrEncerrado: o técnico, o Central ou o usuário encerrou
var ErrEncerrado = errors.New("sessão encerrada")

// Transmitir manda a tela e aplica a entrada até a conexão cair, o contexto acabar ou o tempo máximo
func Transmitir(ctx context.Context, con Conexao, tela Tela, ent Entrada) error {
	ctx, cancel := context.WithTimeout(ctx, DuracaoMax)
	defer cancel()
	confirma := make(chan struct{}, 1)
	inteiro := make(chan struct{}, 1)
	erroLeitura := make(chan error, 1)
	var limites struct {
		sync.Mutex
		l, a int
	}
	go func() {
		for {
			m, err := con.Ler()
			if err != nil {
				erroLeitura <- err
				cancel()
				return
			}
			var e Evento
			if json.Unmarshal(m, &e) != nil {
				continue
			}
			var tipo struct {
				Tipo string `json:"tipo"`
			}
			if json.Unmarshal(m, &tipo) == nil && tipo.Tipo == "fim" {
				erroLeitura <- ErrEncerrado
				cancel()
				return
			}
			limites.Lock()
			l, a := limites.l, limites.a
			limites.Unlock()
			dentro := func() bool { return e.X >= 0 && e.Y >= 0 && e.X < l && e.Y < a }
			switch e.T {
			case "a":
				select {
				case confirma <- struct{}{}:
				default:
				}
			case "q":
				select {
				case inteiro <- struct{}{}:
				default:
				}
			case "m":
				if dentro() {
					ent.Mover(e.X, e.Y)
				}
			case "b":
				if e.B >= 0 && e.B <= 2 {
					ent.Botao(e.B, e.desce())
				}
			case "w":
				if d := e.num(); d >= -2400 && d <= 2400 {
					ent.Roda(d)
				}
			case "k":
				if len(e.C) > 0 && len(e.C) <= 24 {
					ent.Tecla(e.C, e.desce())
				}
			case "txt":
				if r := []rune(e.S); len(r) > 0 && len(r) <= MaxTexto {
					ent.Texto(e.S)
				}
			}
		}
	}()

	var ant *image.RGBA
	buf := new(bytes.Buffer)
	var falhandoDesde time.Time
	for {
		inicio := time.Now()
		img, err := tela.Capturar()
		if err != nil {
			if falhandoDesde.IsZero() {
				falhandoDesde = inicio
			}
			if time.Since(falhandoDesde) > FalhaCaptura {
				return err
			}
			select {
			case err := <-erroLeitura:
				return err
			case <-ctx.Done():
				return ErrEncerrado
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		falhandoDesde = time.Time{}
		l, a := img.Rect.Dx(), img.Rect.Dy()
		select {
		case <-inteiro:
			ant = nil
		default:
		}
		if ant == nil || ant.Rect != img.Rect {
			limites.Lock()
			limites.l, limites.a = l, a
			limites.Unlock()
			cab := make([]byte, 5)
			cab[0] = 3
			binary.BigEndian.PutUint16(cab[1:], uint16(l))
			binary.BigEndian.PutUint16(cab[3:], uint16(a))
			if err := con.Binario(cab); err != nil {
				return err
			}
			ant = nil
		}
		enviados := 0
		for y := 0; y < a; y += Bloco {
			for x := 0; x < l; x += Bloco {
				r := image.Rect(x, y, min(x+Bloco, l), min(y+Bloco, a)).Add(img.Rect.Min)
				if ant != nil && igual(ant, img, r) {
					continue
				}
				buf.Reset()
				cab := make([]byte, 9)
				cab[0] = 1
				binary.BigEndian.PutUint16(cab[1:], uint16(x))
				binary.BigEndian.PutUint16(cab[3:], uint16(y))
				binary.BigEndian.PutUint16(cab[5:], uint16(r.Dx()))
				binary.BigEndian.PutUint16(cab[7:], uint16(r.Dy()))
				buf.Write(cab)
				if err := jpeg.Encode(buf, img.SubImage(r), &jpeg.Options{Quality: QualidadeJPEG}); err != nil {
					return err
				}
				if err := con.Binario(append([]byte(nil), buf.Bytes()...)); err != nil {
					return err
				}
				enviados++
			}
		}
		ant = img
		if enviados > 0 {
			if err := con.Binario([]byte{2}); err != nil {
				return err
			}
			// controle de fluxo: o próximo quadro só depois que o navegador desenhou este
			select {
			case <-confirma:
			case <-time.After(EsperaConfirm):
			case <-ctx.Done():
			}
		}
		select {
		case err := <-erroLeitura:
			return err
		case <-ctx.Done():
			select {
			case err := <-erroLeitura:
				return err
			default:
			}
			return ErrEncerrado
		case <-time.After(max(IntervaloMin-time.Since(inicio), 10*time.Millisecond)):
		}
	}
}

// igual compara o bloco r das duas imagens linha a linha
func igual(a, b *image.RGBA, r image.Rectangle) bool {
	for y := r.Min.Y; y < r.Max.Y; y++ {
		i := a.PixOffset(r.Min.X, y)
		j := b.PixOffset(r.Min.X, y)
		n := r.Dx() * 4
		if !bytes.Equal(a.Pix[i:i+n], b.Pix[j:j+n]) {
			return false
		}
	}
	return true
}
