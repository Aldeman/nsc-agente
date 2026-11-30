//go:build linux

package backup

import "os/exec"

// Linux (servidores): roda com a prioridade do serviço; a banda é limitada pelo plano
func baixaPrioridade(c *exec.Cmd) {}
