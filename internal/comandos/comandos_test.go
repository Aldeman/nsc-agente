package comandos

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func assinar(priv ed25519.PrivateKey, c map[string]any) Assinado {
	b, _ := json.Marshal(c)
	return Assinado{Comando: base64.StdEncoding.EncodeToString(b), Assinatura: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}
}

func TestVerificar(t *testing.T) {
	ItensPrograma["7zip"] = true
	ItensCorrecao["firewall"] = true
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, outra, _ := ed25519.GenerateKey(rand.Reader)
	agora := time.Now()
	exp := agora.Add(time.Hour).Format(time.RFC3339)
	base := func(tipo string, params any) map[string]any {
		return map[string]any{"id": "c1", "estacao": "e1", "tipo": tipo, "params": params, "emitido": agora.Format(time.RFC3339), "expira": exp}
	}
	nunca := func(string) bool { return false }

	for _, ok := range []map[string]any{
		base("defender.scan", map[string]string{"tipo": "rapido"}),
		base("defender.assinaturas", map[string]any{}),
		base("coletar.agora", map[string]string{"tipo": "defender"}),
		base("coletar.agora", nil),
		base("programa.atualizar", map[string]string{"item": "7zip", "versao": "26.06"}),
		base("windows.atualizar", map[string]any{}),
		base("usb.politica", map[string]string{"modo": "bloqueado"}),
		base("usb.politica", map[string]string{"modo": "leitura"}),
		base("edr.politica", map[string]bool{"ligado": true}),
		base("processo.encerrar", map[string]any{"pid": 4321, "imagem": `C:\Users\ana\AppData\Local\Temp\x.exe`}),
		base("estacao.isolar", nil),
		base("correcao.aplicar", map[string]any{"correcao": "firewall", "desfazer": true}),
		base("estacao.liberar", map[string]any{}),
		base("firewall.isolar", map[string]any{"ip": "192.168.0.10", "minutos": 1440, "motivo": "ransomware"}),
		base("firewall.liberar", map[string]any{"ip": "10.1.2.3"}),
		base("firewall.identidades", map[string]any{"itens": []map[string]string{{"ip": "172.16.0.5", "usuario": `EMPRESA\ana`, "estacao": "PC-01"}}}),
		base("estacao.consulta", map[string]any{"campo": "dominio", "termo": "anydesk.com", "desde": agora.Add(-time.Hour).Format(time.RFC3339), "ate": agora.Format(time.RFC3339), "limite": 50}),
	} {
		if _, err := Verificar(assinar(priv, ok), pub, "e1", agora, nunca); err != nil {
			t.Errorf("%v: %v", ok["tipo"], err)
		}
	}

	casos := map[string]struct {
		a     Assinado
		visto bool
		erro  string
	}{
		"outra chave":            {a: assinar(outra, base("defender.assinaturas", nil)), erro: "assinatura"},
		"outra estação":          {a: assinar(priv, map[string]any{"id": "c1", "estacao": "e2", "tipo": "defender.assinaturas", "expira": exp}), erro: "outra estação"},
		"expirado":               {a: assinar(priv, map[string]any{"id": "c1", "estacao": "e1", "tipo": "defender.assinaturas", "expira": agora.Add(-time.Hour).Format(time.RFC3339)}), erro: "expirado"},
		"repetido":               {a: assinar(priv, base("defender.assinaturas", nil)), visto: true, erro: "repetido"},
		"tipo fora da lista":     {a: assinar(priv, base("executar", map[string]string{"cmd": "whoami"})), erro: "desconhecido"},
		"parâmetro a mais":       {a: assinar(priv, base("defender.scan", map[string]string{"tipo": "rapido", "caminho": `C:\`})), erro: "parâmetros"},
		"scan inválido":          {a: assinar(priv, base("defender.scan", map[string]string{"tipo": "tudo"})), erro: "parâmetros"},
		"isolar IP público":      {a: assinar(priv, base("firewall.isolar", map[string]any{"ip": "8.8.8.8", "minutos": 60, "motivo": ""})), erro: "parâmetros"},
		"isolar prazo enorme":    {a: assinar(priv, base("firewall.isolar", map[string]any{"ip": "10.0.0.1", "minutos": 999999, "motivo": ""})), erro: "parâmetros"},
		"identidade da internet": {a: assinar(priv, base("firewall.identidades", map[string]any{"itens": []map[string]string{{"ip": "1.1.1.1", "usuario": "x"}}})), erro: "parâmetros"},
		"coleta inválida":        {a: assinar(priv, base("coletar.agora", map[string]string{"tipo": "senhas"})), erro: "parâmetros"},
		"programa fora":          {a: assinar(priv, base("programa.atualizar", map[string]string{"item": "virus", "versao": "1.0"})), erro: "parâmetros"},
		"versão com caminho":     {a: assinar(priv, base("programa.atualizar", map[string]string{"item": "7zip", "versao": "../../x"})), erro: "parâmetros"},
		"usb modo inválido":      {a: assinar(priv, base("usb.politica", map[string]string{"modo": "formatar"})), erro: "parâmetros"},
		"encerrar pid 4":         {a: assinar(priv, base("processo.encerrar", map[string]any{"pid": 4, "imagem": `C:\x.exe`})), erro: "parâmetros"},
		"encerrar sem caminho":   {a: assinar(priv, base("processo.encerrar", map[string]any{"pid": 900, "imagem": "x.exe"})), erro: "parâmetros"},
		"correção fora da lista": {a: assinar(priv, base("correcao.aplicar", map[string]any{"correcao": "formatar_c"})), erro: "parâmetros"},
		"correção com script":    {a: assinar(priv, base("correcao.aplicar", map[string]any{"correcao": "firewall", "script": "x"})), erro: "parâmetros"},
		"isolar com parâmetro":   {a: assinar(priv, base("estacao.isolar", map[string]any{"permitir": "0.0.0.0/0"})), erro: "parâmetros"},
		"usb sem modo":           {a: assinar(priv, base("usb.politica", nil)), erro: "parâmetros"},
		"url no lugar":           {a: assinar(priv, base("programa.atualizar", map[string]string{"item": "7zip", "versao": "26.06", "url": "https://mal/x.exe"})), erro: "parâmetros"},
	}
	for nome, c := range casos {
		_, err := Verificar(c.a, pub, "e1", agora, func(string) bool { return c.visto })
		if err == nil || !strings.Contains(err.Error(), c.erro) {
			t.Errorf("%s: esperava erro %q, veio %v", nome, c.erro, err)
		}
	}
	// adulterar o corpo depois de assinado
	a := assinar(priv, base("defender.scan", map[string]string{"tipo": "rapido"}))
	b, _ := base64.StdEncoding.DecodeString(a.Comando)
	a.Comando = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(b), "rapido", "completo", 1)))
	if _, err := Verificar(a, pub, "e1", agora, nunca); err == nil {
		t.Error("comando adulterado passou")
	}
}

func TestChaveEmbutida(t *testing.T) {
	if _, err := ChavePublica(); err != nil {
		t.Fatal(err)
	}
}
