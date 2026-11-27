//go:build linux

package coleta

import (
	"context"
	"testing"
)

func TestVizinhos(t *testing.T) {
	// na máquina de testes há vizinhos de verdade; nada FAILED nem sem MAC entra
	l := vizinhos(context.Background())
	for _, x := range l {
		m := x.(map[string]any)
		if m["mac"] == "" {
			t.Errorf("sem MAC: %v", m)
		}
	}
}
