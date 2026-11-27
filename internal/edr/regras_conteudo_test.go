package edr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// As regras de verdade ficam no Central. Para testá-las com este motor:
//
//	NSC_CONTEUDO_EDR=/caminho/da/pasta/edr go test ./internal/edr/
//
// (a pasta tem regras/*.yml e casos.json: [{"regra": id, "evento": {...}, "casa": bool}])
func TestRegrasDoConteudo(t *testing.T) {
	dir := os.Getenv("NSC_CONTEUDO_EDR")
	if dir == "" {
		t.Skip("NSC_CONTEUDO_EDR não definida")
	}
	arqs, _ := filepath.Glob(filepath.Join(dir, "regras", "*.yml"))
	m := map[string][]byte{}
	for _, a := range arqs {
		b, err := os.ReadFile(a)
		if err != nil {
			t.Fatal(err)
		}
		m[filepath.Base(a)] = b
	}
	rs, err := CompilarRegras(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		t.Fatal("nenhuma regra")
	}
	porID := map[string]*Regra{}
	for _, r := range rs {
		porID[r.ID] = r
	}
	b, err := os.ReadFile(filepath.Join(dir, "casos.json"))
	if err != nil {
		t.Fatal(err)
	}
	var casos []struct {
		Regra  string `json:"regra"`
		Evento Evento `json:"evento"`
		Casa   bool   `json:"casa"`
	}
	if err := json.Unmarshal(b, &casos); err != nil {
		t.Fatal(err)
	}
	for _, c := range casos {
		r := porID[c.Regra]
		if r == nil {
			t.Errorf("regra %s não existe", c.Regra)
			continue
		}
		if got := r.Casa(c.Evento); got != c.Casa {
			t.Errorf("%s com %v: esperava %v", c.Regra, c.Evento, c.Casa)
		}
	}
}
