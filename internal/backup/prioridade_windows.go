//go:build windows

package backup

import (
	"os/exec"
	"syscall"
)

// backup em segundo plano: prioridade abaixo do normal e sem janela
func baixaPrioridade(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00004000 | 0x08000000} // BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW
}
