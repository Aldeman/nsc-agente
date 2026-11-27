package laco

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"nscontrol.com.br/agente/internal/comandos"
	"nscontrol.com.br/agente/internal/estado"
)

func assinado(priv ed25519.PrivateKey, id, estacao string) comandos.Assinado {
	b, _ := json.Marshal(map[string]any{"id": id, "estacao": estacao, "tipo": "coletar.agora", "params": map[string]string{"tipo": "postura"},
		"emitido": time.Now().Format(time.RFC3339), "expira": time.Now().Add(time.Hour).Format(time.RFC3339)})
	return comandos.Assinado{Comando: base64.StdEncoding.EncodeToString(b), Assinatura: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}
}

// "coletar agora" assinado: executa, responde e reenvia a coleta mesmo sem mudança.
// Comando forjado (outra chave): ignorado, sem resposta.
func TestComandoColetarAgora(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, forjadora, _ := ed25519.GenerateKey(rand.Reader)
	var mu sync.Mutex
	envios := map[string]int{}
	resultados := map[string]string{}
	checkins := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var corpo map[string]any
		_ = json.NewDecoder(r.Body).Decode(&corpo)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v1/checkin":
			checkins++
			var cmds []comandos.Assinado
			if checkins == 2 { // depois da 1ª coleta já ter ido
				cmds = []comandos.Assinado{assinado(priv, "bom", "est-1"), assinado(forjadora, "forjado", "est-1")}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"checkinSegundos": 15, "comandos": cmds})
		case r.URL.Path == "/v1/coleta":
			envios[corpo["tipo"].(string)]++
			w.WriteHeader(204)
		case strings.HasPrefix(r.URL.Path, "/v1/comandos/"):
			resultados[strings.Split(r.URL.Path, "/")[3]] = corpo["resultado"].(string)
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cli, _ := cliente.NovoComCA(srv.URL, ca, nil)
	est, _ := estado.Abrir(t.TempDir())
	est.Estacao = "est-1"
	ag := &Agente{Versao: "teste", Estado: est, Cliente: cli, ChaveComandos: pub, Coletores: []coleta.Coletor{
		{Tipo: "postura", Intervalo: time.Hour, Coletar: func(context.Context) (any, error) { return map[string]int{"x": 1}, nil }},
	}}
	// check-ins a cada 15 s seria lento: encurta a variação forçando várias voltas
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			time.Sleep(200 * time.Millisecond)
			mu.Lock()
			pronto := resultados["bom"] != "" && envios["postura"] >= 2
			mu.Unlock()
			if pronto {
				cancel()
			}
		}
	}()
	_ = ag.Executar(ctx)

	mu.Lock()
	defer mu.Unlock()
	if resultados["bom"] != "coleta agendada" {
		t.Fatalf("comando bom sem resposta: %v", resultados)
	}
	if _, ok := resultados["forjado"]; ok {
		t.Fatal("respondeu a um comando forjado")
	}
	if envios["postura"] < 2 {
		t.Fatalf("coletar agora não reenviou a coleta sem mudança (envios: %d)", envios["postura"])
	}
	if !est.ComandoVisto("bom") || est.ComandoVisto("forjado") {
		t.Fatal("registro de comandos vistos errado")
	}
}
