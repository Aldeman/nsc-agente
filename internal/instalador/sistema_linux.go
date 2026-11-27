//go:build linux

package instalador

import (
	"context"
	"errors"
)

func verificarAssinatura(string) (string, error) { return "", errors.New("só no Windows") }

func executar(context.Context, *Escolhido, string) (int, string, error) {
	return -1, "", errors.New("atualização de programas pelo catálogo só existe no Windows")
}
