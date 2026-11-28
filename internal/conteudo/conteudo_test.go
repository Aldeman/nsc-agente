package conteudo

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"nscontrol.com.br/agente/internal/coleta"
)

func plano() *coleta.PlanoFirewall {
	p := &coleta.PlanoFirewall{}
	p.API.Base = "https://127.0.0.1:8443/api/"
	p.API.Rotas = []string{"estado", "links/agora"}
	p.Loki.Base = "http://127.0.0.1:3100/x/"
	r := &p.Loki.Relatorio
	r.PorSite, r.PorUsuario, r.BytesSite, r.BytesUsuario = "a", "b", "c", "d"
	p.Loki.Consulta.PorSite, p.Loki.Consulta.Bytes, p.Loki.Consulta.Quem = "e", "f", "g"
	p.Loki.Seletores = map[string]string{"ip": `{job="x"} |= "{termo}"`}
	p.Categorias = "/srv/listas"
	return p
}

func assinar(t *testing.T, priv ed25519.PrivateKey, c any, comPrefixo bool) Assinado {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	msg := b
	if comPrefixo {
		msg = append([]byte(prefixo), b...)
	}
	return Assinado{Corpo: base64.StdEncoding.EncodeToString(b), Assinatura: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}
}

func TestVerificarAplicarGuardar(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := map[string]any{"versao": 1, "edr": map[string]any{
		"regras": map[string]string{"r.yml": "title: t\nid: r1\nlevel: low\nlogsource: {product: windows, category: process_creation}\ndetection:\n  s: {Image|endswith: '\\x.exe'}\n  condition: s\n"},
		"sysmon": "<Sysmon/>"}, "firewall": plano()}
	a := assinar(t, priv, c, true)
	x, err := Verificar(a, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Hash()) != 64 {
		t.Fatal("hash")
	}
	regras, err := Aplicar(x)
	if err != nil || len(regras) != 1 {
		t.Fatalf("%v %v", regras, err)
	}
	dir := t.TempDir()
	if err := Guardar(dir, a); err != nil {
		t.Fatal(err)
	}
	y, err := Carregar(dir, pub)
	if err != nil || y.Hash() != x.Hash() {
		t.Fatalf("%v", err)
	}
	if _, err := Carregar(t.TempDir(), pub); !os.IsNotExist(err) {
		t.Fatalf("sem arquivo deveria ser ErrNotExist: %v", err)
	}
}

func TestRecusas(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, outra, _ := ed25519.GenerateKey(rand.Reader)
	ok := map[string]any{"versao": 1}
	if _, err := Verificar(assinar(t, priv, ok, false), pub); err == nil {
		t.Error("assinatura sem o prefixo (como a de um comando) não pode valer")
	}
	if _, err := Verificar(assinar(t, outra, ok, true), pub); err == nil {
		t.Error("outra chave")
	}
	if _, err := Verificar(assinar(t, priv, map[string]any{"versao": 2}, true), pub); err == nil {
		t.Error("versão desconhecida")
	}
	ruins := []func(p *coleta.PlanoFirewall){
		func(p *coleta.PlanoFirewall) { p.API.Base = "https://10.0.0.1:8443/api/" },
		func(p *coleta.PlanoFirewall) { p.Loki.Base = "http://exemplo.com/x/" },
		func(p *coleta.PlanoFirewall) { p.API.Rotas = []string{"../segredo"} },
		func(p *coleta.PlanoFirewall) { p.API.Rotas = []string{"a?b=1"} },
		func(p *coleta.PlanoFirewall) { p.Categorias = "/srv/../etc" },
		func(p *coleta.PlanoFirewall) { p.Categorias = "relativa" },
		func(p *coleta.PlanoFirewall) { p.Loki.Relatorio.PorSite = "" },
		func(p *coleta.PlanoFirewall) { p.Loki.Consulta.QuemPor = map[string]string{"ip": "user) or vector(1"} },
	}
	for i, f := range ruins {
		p := plano()
		f(p)
		c, err := Verificar(assinar(t, priv, map[string]any{"versao": 1, "firewall": p}, true), pub)
		if err != nil || c.Firewall != nil || c.Aviso == "" {
			t.Errorf("plano ruim %d: devia ser descartado sem recusar o conteúdo (%v)", i, err)
		}
	}
}

// o plano do firewall traz caminhos Linux; um agente no Windows não pode recusar o conteúdo por isso
func TestPlanoComCaminhoLinuxValeEmQualquerSO(t *testing.T) {
	p := plano()
	p.Categorias = "/usr/local/etc/e2guardian/lists/blacklists"
	if err := p.Validar(); err != nil {
		t.Fatal(err)
	}
}
