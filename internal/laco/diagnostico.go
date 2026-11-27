package laco

import (
	"fmt"
	"log"
	"runtime"
	"sync"
	"time"
)

// Diagnóstico remoto: os últimos erros e o resultado de cada coleta vão no check-in e aparecem
// no detalhe da estação no Central (sem precisar abrir o log na máquina).

type evento struct {
	Em  string `json:"em"`
	Msg string `json:"msg"`
}

type infoColeta struct {
	UltimaEm  string `json:"ultimaEm,omitempty"`
	DuracaoMs int64  `json:"duracaoMs,omitempty"`
	Erro      string `json:"erro,omitempty"`
}

type diagnostico struct {
	mu       sync.Mutex
	iniciado time.Time
	erros    []evento
	coletas  map[string]infoColeta
}

const maxErros = 20

func novoDiagnostico() *diagnostico {
	return &diagnostico{iniciado: time.Now(), coletas: map[string]infoColeta{}}
}

// erro registra no log e guarda para o próximo check-in
func (d *diagnostico) erro(formato string, args ...any) {
	msg := fmt.Sprintf(formato, args...)
	log.Print(msg)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.erros = append(d.erros, evento{Em: time.Now().Format(time.RFC3339), Msg: msg})
	if len(d.erros) > maxErros {
		d.erros = d.erros[len(d.erros)-maxErros:]
	}
}

func (d *diagnostico) coleta(tipo string, inicio time.Time, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	i := infoColeta{UltimaEm: time.Now().Format(time.RFC3339), DuracaoMs: time.Since(inicio).Milliseconds()}
	if err != nil {
		i.Erro = err.Error()
	}
	d.coletas[tipo] = i
}

func (d *diagnostico) resumo() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	coletas := map[string]infoColeta{}
	for k, v := range d.coletas {
		coletas[k] = v
	}
	return map[string]any{
		"iniciadoEm": d.iniciado.Format(time.RFC3339),
		"plataforma": runtime.GOOS + "/" + runtime.GOARCH,
		"erros":      append([]evento{}, d.erros...),
		"coletas":    coletas,
	}
}
