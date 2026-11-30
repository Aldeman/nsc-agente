//go:build windows

package remoto

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"sync"

	"golang.org/x/net/websocket"
)

// conexão WebSocket com o Central para o Transmitir
type conWS struct {
	ws  *websocket.Conn
	uma sync.Once
}

func (c *conWS) Ler() ([]byte, error) {
	var b []byte
	err := websocket.Message.Receive(c.ws, &b)
	return b, err
}
func (c *conWS) Texto(b []byte) error   { return websocket.Message.Send(c.ws, string(b)) }
func (c *conWS) Binario(b []byte) error { return websocket.Message.Send(c.ws, b) }
func (c *conWS) Fechar()                { c.uma.Do(func() { c.ws.Close() }) }

func (c *conWS) json(v any) {
	b, _ := json.Marshal(v)
	_ = c.Texto(b)
}

// Discador: abre o WebSocket autenticado com o Central (cliente.Cliente.WebSocket)
type Discador func(caminho string) (*websocket.Conn, error)

// ExecutarAuxiliar roda na sessão do usuário (aberto por Lancar): consentimento, aviso e transmissão
func ExecutarAuxiliar(discar Discador, sessao, tecnico string) error {
	runtime.LockOSThread() // a captura troca a área de trabalho da thread
	CienteDPI()
	usuario := UsuarioDaSessao()
	aceito := usuario == "" // ninguém logado (servidor, tela de logon): entra direto, fica registrado
	if !aceito {
		aceito = Perguntar("NSControl – Acesso remoto",
			fmt.Sprintf("%s quer acessar este computador para dar suporte.\n\nPermitir o acesso remoto?\n\n(Sem resposta em 1 minuto, o acesso é recusado.)", tecnico), 60_000)
	}
	ws, err := discar("/v1/remoto/" + sessao)
	if err != nil {
		return fmt.Errorf("conectar ao Central: %w", err)
	}
	con := &conWS{ws: ws}
	defer con.Fechar()
	if !aceito {
		con.json(map[string]any{"tipo": "recusado", "usuario": usuario})
		return nil
	}
	consentimento := "aceito"
	if usuario == "" {
		consentimento = "sem_usuario"
	}
	_, _, l, a := areaVirtual()
	con.json(map[string]any{"tipo": "ola", "consentimento": consentimento, "usuario": usuario, "largura": l, "altura": a})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// aviso visível enquanto dura; OK = encerrar
	go func() {
		runtime.LockOSThread()
		Avisar("NSControl – Acesso remoto em andamento",
			fmt.Sprintf("%s está acessando este computador.\n\nClique em OK para encerrar o acesso.", tecnico))
		con.json(map[string]any{"tipo": "fim", "motivo": "o usuário da estação encerrou"})
		cancel()
		con.Fechar()
	}()
	err = Transmitir(ctx, con, &TelaGDI{}, NovaEntrada())
	if err == ErrEncerrado {
		return nil
	}
	return err
}
