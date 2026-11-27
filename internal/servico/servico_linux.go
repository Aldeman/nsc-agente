//go:build linux

package servico

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

const Nome = "nscontrol-agente"

const unit = `[Unit]
Description=NSControl Agente
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/sbin/nscontrol-agente executar
Restart=on-failure
RestartSec=30
PrivateTmp=yes
NoNewPrivileges=yes
ProtectHome=read-only
ProtectSystem=full
# a atualização automática grava o binário novo ao lado do atual (/usr/local/sbin/nscontrol-agente.novo)
ReadWritePaths=/var/lib/nscontrol-agente /usr/local/sbin

[Install]
WantedBy=multi-user.target
`

func ComoServico() bool { return false }

// Linux: systemd (Restart=on-failure) sobe de novo quando o processo sai com erro
func Rodar(executar func(context.Context) error) error { return executar(context.Background()) }

// Instalar (provisório até os pacotes .deb/.rpm da E4): copia o binário e cria a unit do systemd.
func Instalar() error {
	origem, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(origem)
	if err != nil {
		return err
	}
	if err := os.WriteFile("/usr/local/sbin/nscontrol-agente.novo", b, 0o755); err != nil {
		return fmt.Errorf("rode como root: %w", err)
	}
	if err := os.Rename("/usr/local/sbin/nscontrol-agente.novo", "/usr/local/sbin/nscontrol-agente"); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/systemd/system/"+Nome+".service", []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", Nome}, {"restart", Nome}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %v: %s", args, err, out)
		}
	}
	return nil
}

func Desinstalar() error {
	_ = exec.Command("systemctl", "disable", "--now", Nome).Run()
	_ = os.Remove("/etc/systemd/system/" + Nome + ".service")
	_ = os.Remove("/usr/local/sbin/nscontrol-agente")
	return exec.Command("systemctl", "daemon-reload").Run()
}
