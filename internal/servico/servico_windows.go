//go:build windows

// Pacote servico: integração com o gerenciador de serviços do Windows.
package servico

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const Nome = "nsc-agente"

var PastaPrograma = filepath.Join(os.Getenv("ProgramFiles"), "NSControl", "Agente")

func ComoServico() bool {
	s, _ := svc.IsWindowsService()
	return s
}

type tratador struct{ executar func(context.Context) error }

func (t *tratador) Execute(_ []string, pedidos <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fim := make(chan struct{})
	var erro error
	go func() { erro = t.executar(ctx); close(fim) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case p := <-pedidos:
			switch p.Cmd {
			case svc.Interrogate:
				st <- p.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-fim:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		case <-fim:
			// saída com erro (ex.: versão nova instalada): o SCM reinicia pelo plano de recuperação
			if erro != nil {
				return false, 1
			}
			return false, 0
		}
	}
}

func Rodar(executar func(context.Context) error) error {
	garantirRecuperacao()
	return svc.Run(Nome, &tratador{executar})
}

// curto de propósito: cada atualização conta como "falha" para o Windows; com 5 min no 3º passo a
// versão nova demorava a subir quando já houvera reinícios no mesmo dia
var planoRecuperacao = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
	{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
}

// garantirRecuperacao: reinicia também quando o serviço sai com erro (não só em falha grave) —
// é assim que a versão nova sobe depois de uma atualização. Idempotente; roda a cada partida.
func garantirRecuperacao() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(Nome)
	if err != nil {
		return
	}
	defer s.Close()
	_ = s.SetRecoveryActions(planoRecuperacao, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
}

// Instalar copia o executável para Program Files, registra o serviço (automático, com
// reinício em caso de falha) e o inicia. Se já existir, só atualiza o executável e reinicia.
func Instalar() error {
	origem, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(PastaPrograma, 0o755); err != nil {
		return err
	}
	destino := filepath.Join(PastaPrograma, "nsc-agente.exe")
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("gerenciador de serviços (rode como administrador): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Nome); err == nil {
		parar(s)
		s.Close()
	}
	if !mesmoArquivo(origem, destino) {
		if err := copiar(origem, destino); err != nil {
			return err
		}
	}
	s, err := m.OpenService(Nome)
	if err != nil {
		s, err = m.CreateService(Nome, destino, mgr.Config{
			DisplayName:      "NSControl Agente",
			Description:      "Inventário e segurança da estação para o NSControl Central.",
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
		}, "executar")
		if err != nil {
			return err
		}
	}
	defer s.Close()
	_ = s.SetRecoveryActions(planoRecuperacao, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return s.Start()
}

func Desinstalar() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(Nome)
	if err != nil {
		return nil
	}
	defer s.Close()
	parar(s)
	return s.Delete()
}

func parar(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	for i := 0; err == nil && st.State != svc.Stopped && i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		st, err = s.Query()
	}
}

func mesmoArquivo(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

func copiar(de, para string) error {
	o, err := os.Open(de)
	if err != nil {
		return err
	}
	defer o.Close()
	tmp := para + ".novo"
	d, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(d, o); err != nil {
		d.Close()
		return err
	}
	if err := d.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, para)
}
