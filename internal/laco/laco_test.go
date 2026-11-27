package laco

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"nscontrol.com.br/agente/internal/cliente"
	"nscontrol.com.br/agente/internal/coleta"
	"nscontrol.com.br/agente/internal/estado"
)

// Uma coleta travada e outra em pânico não podem impedir o check-in; os erros vão no diagnóstico
// e a coleta boa chega ao Central.
func TestCheckinNaoEsperaColeta(t *testing.T) {
	var mu sync.Mutex
	var checkins []map[string]any
	coletas := map[string]bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var corpo map[string]any
		_ = json.NewDecoder(r.Body).Decode(&corpo)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/checkin":
			checkins = append(checkins, corpo)
			_, _ = w.Write([]byte(`{"checkinSegundos":60,"querColetas":[]}`))
		case "/v1/coleta":
			coletas[corpo["tipo"].(string)] = true
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cli, err := cliente.NovoComCA(srv.URL, ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	est, _ := estado.Abrir(t.TempDir())
	tempoMaxColeta = 300 * time.Millisecond
	trava := make(chan struct{})
	defer close(trava)
	ag := &Agente{Versao: "teste", Estado: est, Cliente: cli, Coletores: []coleta.Coletor{
		{Tipo: "presa", Intervalo: time.Hour, Coletar: func(context.Context) (any, error) { <-trava; return nil, nil }},
		{Tipo: "panico", Intervalo: time.Hour, Coletar: func(context.Context) (any, error) { panic("WMI explodiu") }},
		{Tipo: "boa", Intervalo: time.Hour, Coletar: func(context.Context) (any, error) { return map[string]int{"x": 1}, nil }},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = ag.Executar(ctx)

	mu.Lock()
	defer mu.Unlock()
	if len(checkins) == 0 {
		t.Fatal("nenhum check-in: a coleta presa bloqueou o laço")
	}
	if !coletas["boa"] {
		t.Fatal("a coleta boa não chegou: a presa e a do pânico seguraram a fila")
	}
	b, _ := json.Marshal(ag.diag.resumo())
	for _, esperado := range []string{"WMI explodiu", "coleta presa falhou", "abandonada"} {
		if !strings.Contains(string(b), esperado) {
			t.Fatalf("diagnóstico sem %q: %s", esperado, b)
		}
	}
	// e o diagnóstico vai no check-in
	ultimo := checkins[len(checkins)-1]
	if _, ok := ultimo["diagnostico"]; !ok {
		t.Fatal("check-in sem diagnóstico")
	}
}
