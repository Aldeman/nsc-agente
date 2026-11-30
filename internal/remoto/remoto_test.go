package remoto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"sync"
	"testing"
	"time"
)

// tela de mentira: 200x130; a partir da 2ª captura um quadrado muda
type telaFalsa struct {
	mu sync.Mutex
	n  int
}

func (t *telaFalsa) Capturar() (*image.RGBA, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.n++
	img := image.NewRGBA(image.Rect(0, 0, 200, 130))
	for i := range img.Pix {
		img.Pix[i] = 0x40
	}
	if t.n >= 2 {
		for y := 70; y < 80; y++ {
			for x := 70; x < 80; x++ {
				img.Set(x, y, color.RGBA{255, 0, 0, 255})
			}
		}
	}
	return img, nil
}

type entradaFalsa struct {
	mu sync.Mutex
	l  []string
}

func (e *entradaFalsa) reg(s string)   { e.mu.Lock(); e.l = append(e.l, s); e.mu.Unlock() }
func (e *entradaFalsa) Mover(x, y int) { e.reg("m") }
func (e *entradaFalsa) Botao(b int, d bool) {
	if d {
		e.reg("b+")
	} else {
		e.reg("b-")
	}
}
func (e *entradaFalsa) Roda(d int)             { e.reg("w") }
func (e *entradaFalsa) Tecla(c string, d bool) { e.reg("k:" + c) }
func (e *entradaFalsa) Texto(s string)         { e.reg("t:" + s) }

type conFalsa struct {
	entrada chan []byte
	mu      sync.Mutex
	saida   [][]byte
	quadros chan struct{}
}

func (c *conFalsa) Ler() ([]byte, error) {
	m, ok := <-c.entrada
	if !ok {
		return nil, errors.New("fechada")
	}
	return m, nil
}
func (c *conFalsa) Texto(b []byte) error { return nil }
func (c *conFalsa) Binario(b []byte) error {
	c.mu.Lock()
	c.saida = append(c.saida, b)
	c.mu.Unlock()
	if len(b) == 1 && b[0] == 2 {
		c.quadros <- struct{}{}
	}
	return nil
}
func (c *conFalsa) Fechar() {}

func TestTransmitirBlocosQueMudamEEntrada(t *testing.T) {
	con := &conFalsa{entrada: make(chan []byte, 10), quadros: make(chan struct{}, 10)}
	ent := &entradaFalsa{}
	fim := make(chan error, 1)
	go func() { fim <- Transmitir(context.Background(), con, &telaFalsa{}, ent) }()

	<-con.quadros // 1º quadro: tela inteira
	con.mu.Lock()
	primeiro := len(con.saida)
	tam := con.saida[0]
	con.mu.Unlock()
	if tam[0] != 3 || binary.BigEndian.Uint16(tam[1:]) != 200 || binary.BigEndian.Uint16(tam[3:]) != 130 {
		t.Fatalf("cabeçalho de tamanho errado: %v", tam)
	}
	// 200x130 em blocos de 64 = 4x3 = 12 blocos + tamanho + fim
	if primeiro != 14 {
		t.Fatalf("1º quadro com %d mensagens", primeiro)
	}
	// bloco decodifica
	b := con.saida[1]
	if b[0] != 1 {
		t.Fatal("bloco sem tipo 1")
	}
	if _, err := jpeg.Decode(bytes.NewReader(b[9:])); err != nil {
		t.Fatal(err)
	}
	// sem confirmação o próximo quadro espera (até EsperaConfirm); com ela, sai: só o bloco do quadrado
	con.entrada <- []byte(`{"t":"a"}`)
	select {
	case <-con.quadros:
	case <-time.After(2 * time.Second):
		t.Fatal("2º quadro não veio")
	}
	con.mu.Lock()
	novos := con.saida[primeiro:]
	con.mu.Unlock()
	if len(novos) != 2 || novos[0][0] != 1 || binary.BigEndian.Uint16(novos[0][1:]) != 64 || binary.BigEndian.Uint16(novos[0][3:]) != 64 {
		t.Fatalf("2º quadro devia ter só o bloco (64,64): %d mensagens", len(novos))
	}

	con.entrada <- []byte(`{"t":"m","x":10,"y":10}`)
	con.entrada <- []byte(`{"t":"m","x":500,"y":10}`) // fora da tela: ignorado
	con.entrada <- []byte(`{"t":"b","b":0,"d":true}`)
	con.entrada <- []byte(`{"t":"b","b":7,"d":true}`) // botão inexistente
	con.entrada <- []byte(`{"t":"k","c":"KeyA","d":true}`)
	con.entrada <- []byte(`{"t":"w","d":120}`)
	con.entrada <- []byte(`{"t":"txt","s":"Senha@ção1"}`)
	con.entrada <- []byte(`{"t":"txt","s":""}`)
	con.entrada <- []byte(`{"tipo":"fim","motivo":"o técnico encerrou"}`)
	select {
	case err := <-fim:
		if !errors.Is(err, ErrEncerrado) {
			t.Fatalf("fim com %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("não encerrou")
	}
	ent.mu.Lock()
	defer ent.mu.Unlock()
	if got := len(ent.l); got != 5 || ent.l[0] != "m" || ent.l[1] != "b+" || ent.l[2] != "k:KeyA" || ent.l[3] != "w" || ent.l[4] != "t:Senha@ção1" {
		t.Fatalf("entrada aplicada: %v", ent.l)
	}
}

// tela que falha nas primeiras capturas (UAC, Ctrl+Alt+Del): a sessão espera e segue
type telaQueFalha struct {
	telaFalsa
	falhas int
}

func (t *telaQueFalha) Capturar() (*image.RGBA, error) {
	if t.falhas > 0 {
		t.falhas--
		return nil, errors.New("BitBlt: acesso negado")
	}
	return t.telaFalsa.Capturar()
}

func TestTransmitirSobreviveAFalhaBreveDaCaptura(t *testing.T) {
	con := &conFalsa{entrada: make(chan []byte, 10), quadros: make(chan struct{}, 10)}
	fim := make(chan error, 1)
	go func() { fim <- Transmitir(context.Background(), con, &telaQueFalha{falhas: 3}, &entradaFalsa{}) }()
	select {
	case <-con.quadros:
	case err := <-fim:
		t.Fatalf("a sessão caiu com a falha breve: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("quadro não veio depois das falhas")
	}
	con.entrada <- []byte(`{"tipo":"fim"}`)
	if err := <-fim; !errors.Is(err, ErrEncerrado) {
		t.Fatalf("fim com %v", err)
	}
}
