package ajuda

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestFormulario(t *testing.T) {
	var recebido string
	s := Novo(func(_ context.Context, m, c string) error { recebido = m + "|" + c; return nil })
	req := func(metodo, host string, corpo url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(metodo, "http://"+host+"/ajuda", strings.NewReader(corpo.Encode()))
		r.Host = host
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := req(http.MethodGet, Endereco, nil); w.Code != 200 || !strings.Contains(w.Body.String(), s.token) {
		t.Fatal("formulário com o token")
	}
	if w := req(http.MethodGet, "evil.example:47871", nil); w.Code != http.StatusForbidden {
		t.Error("outro Host (DNS rebinding) tem de ser recusado")
	}
	if w := req(http.MethodPost, Endereco, url.Values{"t": {"errado"}, "m": {"socorro"}}); w.Code != http.StatusForbidden || recebido != "" {
		t.Error("sem o token não envia")
	}
	if w := req(http.MethodPost, Endereco, url.Values{"t": {s.token}, "m": {"  impressora não imprime  "}, "c": {"ramal 21"}}); !strings.Contains(w.Body.String(), "Pedido enviado") || recebido != "impressora não imprime|ramal 21" {
		t.Fatalf("envio: %q", recebido)
	}
	recebido = ""
	if w := req(http.MethodPost, Endereco, url.Values{"t": {s.token}, "m": {"de novo"}}); !strings.Contains(w.Body.String(), "já enviado") || recebido != "" {
		t.Error("segundo pedido em 30 s é segurado")
	}
}
