//go:build !windows

package remoto

import (
	"errors"

	"golang.org/x/net/websocket"
)

var errSoWindows = errors.New("acesso remoto existe só no Windows")

type Discador func(caminho string) (*websocket.Conn, error)

func Lancar(exe, pasta, sessao, tecnico string) error                { return errSoWindows }
func ExecutarAuxiliar(discar Discador, sessao, tecnico string) error { return errSoWindows }
