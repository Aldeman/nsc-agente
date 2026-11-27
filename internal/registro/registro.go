// Pacote registro: log em arquivo com rotação simples (10 MB × 3), mais o terminal quando interativo.
package registro

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

const tamanhoMax = 10 << 20

type arquivoRotativo struct {
	mu      sync.Mutex
	caminho string
	f       *os.File
	tamanho int64
}

func (a *arquivoRotativo) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil || a.tamanho+int64(len(p)) > tamanhoMax {
		if a.f != nil {
			a.f.Close()
			for i := 2; i >= 1; i-- {
				os.Rename(fmt.Sprintf("%s.%d", a.caminho, i), fmt.Sprintf("%s.%d", a.caminho, i+1))
			}
			os.Rename(a.caminho, a.caminho+".1")
		}
		f, err := os.OpenFile(a.caminho, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		st, _ := f.Stat()
		a.f, a.tamanho = f, st.Size()
	}
	n, err := a.f.Write(p)
	a.tamanho += int64(n)
	return n, err
}

// Configurar direciona o log padrão para <pasta>/agente.log (e stderr, se pedido).
func Configurar(pasta string, tambemTerminal bool) {
	var w io.Writer = &arquivoRotativo{caminho: filepath.Join(pasta, "agente.log")}
	if tambemTerminal {
		w = io.MultiWriter(w, os.Stderr)
	}
	log.SetOutput(w)
	log.SetFlags(log.LstdFlags)
}
