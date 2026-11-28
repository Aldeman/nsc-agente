package atualizacao

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"nscontrol.com.br/agente/internal/estado"
)

type baixadorFalso map[string][]byte

func (b baixadorFalso) Baixar(caminho string, w io.Writer, limite int64) error {
	d, ok := b[caminho]
	if !ok {
		return fmt.Errorf("404")
	}
	_, err := io.Copy(w, io.LimitReader(bytes.NewReader(d), limite+1))
	return err
}

func oferta(t *testing.T, priv ed25519.PrivateKey, versao string, binario []byte, mexer func(map[string]any)) Oferta {
	h := sha256.Sum256(binario)
	m := map[string]any{"produto": "nsc-agente", "versao": versao, "emitidoEm": "2026-11-25T00:00:00Z",
		"arquivos": map[string]any{runtime.GOOS + "/" + runtime.GOARCH: map[string]any{
			"arquivo": "nsc-agente-teste", "sha256": hex.EncodeToString(h[:]), "tamanho": len(binario)}}}
	if mexer != nil {
		mexer(m)
	}
	corpo, _ := json.Marshal(m)
	return Oferta{Manifesto: base64.StdEncoding.EncodeToString(corpo), Assinatura: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, corpo))}
}

func preparar(t *testing.T) (string, *estado.Estado) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "nsc-agente")
	if err := os.WriteFile(exe, []byte("versao-velha"), 0o755); err != nil {
		t.Fatal(err)
	}
	est, err := estado.Abrir(filepath.Join(dir, "dados"))
	if err != nil {
		t.Fatal(err)
	}
	return exe, est
}

func ler(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func TestFluxoCompleto(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	exe, est := preparar(t)
	bin := []byte("versao-nova")
	b := baixadorFalso{"/v1/agente/nsc-agente-teste": bin}

	_, err := Aplicar(oferta(t, priv, "0.3.0", bin, nil), pub, "0.2.5", exe, b, est)
	if !errors.Is(err, ErrReiniciar) {
		t.Fatalf("esperava ErrReiniciar, veio %v", err)
	}
	if ler(t, exe) != "versao-nova" || ler(t, exe+".anterior") != "versao-velha" {
		t.Fatal("troca de executável errada")
	}
	if est.Pendente == nil || est.Pendente.Para != "0.3.0" {
		t.Fatal("pendência não registrada")
	}
	// versão nova sobe e fala com o Central
	if rev, _ := AoIniciar(est, "0.3.0", exe); rev {
		t.Fatal("não deveria reverter na 1ª partida")
	}
	if de, ok := Confirmar(est, "0.3.0", exe); !ok || de != "0.2.5" {
		t.Fatal("não confirmou")
	}
	if _, err := os.Stat(exe + ".anterior"); err == nil {
		t.Fatal(".anterior deveria ter sido apagado")
	}
}

func TestRecusas(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, outra, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("versao-nova")
	casos := map[string]struct {
		o      Oferta
		versao string
		baixar baixadorFalso
	}{
		"assinada por outra chave":   {oferta(t, outra, "0.3.0", bin, nil), "0.2.5", baixadorFalso{"/v1/agente/nsc-agente-teste": bin}},
		"versão mais antiga":         {oferta(t, priv, "0.2.0", bin, nil), "0.2.5", baixadorFalso{"/v1/agente/nsc-agente-teste": bin}},
		"mesma versão":               {oferta(t, priv, "0.2.5", bin, nil), "0.2.5", baixadorFalso{"/v1/agente/nsc-agente-teste": bin}},
		"agente de teste (dev)":      {oferta(t, priv, "0.3.0", bin, nil), "dev", baixadorFalso{"/v1/agente/nsc-agente-teste": bin}},
		"binário trocado no Central": {oferta(t, priv, "0.3.0", bin, nil), "0.2.5", baixadorFalso{"/v1/agente/nsc-agente-teste": []byte("versao-mal")}},
		"caminho no nome do arquivo": {oferta(t, priv, "0.3.0", bin, func(m map[string]any) {
			m["arquivos"].(map[string]any)[runtime.GOOS+"/"+runtime.GOARCH].(map[string]any)["arquivo"] = "../../etc/x"
		}), "0.2.5", baixadorFalso{}},
	}
	for nome, c := range casos {
		t.Run(nome, func(t *testing.T) {
			exe, est := preparar(t)
			_, err := Aplicar(c.o, pub, c.versao, exe, c.baixar, est)
			if err == nil || errors.Is(err, ErrReiniciar) {
				t.Fatalf("deveria recusar, veio %v", err)
			}
			if errors.Is(err, ErrTransitorio) {
				t.Fatalf("recusa de verificação não pode ser temporária: %v", err)
			}
			if ler(t, exe) != "versao-velha" || est.Pendente != nil {
				t.Fatal("executável ou estado mexidos numa oferta recusada")
			}
			if _, err := os.Stat(exe + ".novo"); err == nil {
				t.Fatal("sobrou .novo")
			}
		})
	}
	// manifesto adulterado depois de assinado
	o := oferta(t, priv, "0.3.0", bin, nil)
	corpo, _ := base64.StdEncoding.DecodeString(o.Manifesto)
	corpo = bytes.Replace(corpo, []byte("0.3.0"), []byte("9.9.9"), 1)
	o.Manifesto = base64.StdEncoding.EncodeToString(corpo)
	if _, err := Verificar(o, pub); err == nil {
		t.Fatal("manifesto adulterado passou")
	}
}

// download interrompido (notebook suspenso, rede caiu): falha temporária, tenta de novo logo
func TestDownloadInterrompidoETemporario(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	exe, est := preparar(t)
	_, err := Aplicar(oferta(t, priv, "0.3.0", []byte("versao-nova"), nil), pub, "0.2.5", exe, baixadorFalso{}, est)
	if !errors.Is(err, ErrTransitorio) {
		t.Fatalf("esperava ErrTransitorio, veio %v", err)
	}
	if ler(t, exe) != "versao-velha" || est.Pendente != nil {
		t.Fatal("executável ou estado mexidos num download que falhou")
	}
}

func TestVoltaSozinhaSeNaoConfirma(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	exe, est := preparar(t)
	bin := []byte("versao-nova-quebrada")
	if _, err := Aplicar(oferta(t, priv, "0.3.0", bin, nil), pub, "0.2.5", exe, baixadorFalso{"/v1/agente/nsc-agente-teste": bin}, est); !errors.Is(err, ErrReiniciar) {
		t.Fatal(err)
	}
	for i := 1; i <= tentativasMax; i++ {
		if rev, _ := AoIniciar(est, "0.3.0", exe); rev {
			t.Fatalf("reverteu cedo demais (partida %d)", i)
		}
	}
	rev, err := AoIniciar(est, "0.3.0", exe)
	if err != nil || !rev {
		t.Fatalf("deveria ter revertido: %v %v", rev, err)
	}
	if ler(t, exe) != "versao-velha" || est.Pendente != nil || est.UltimaFalha == "" {
		t.Fatal("não voltou para a anterior")
	}
	// a anterior sobe normalmente
	if rev, _ := AoIniciar(est, "0.2.5", exe); rev {
		t.Fatal("a versão anterior não deve reverter")
	}
}

func TestMaisNova(t *testing.T) {
	for _, c := range []struct {
		a, b string
		r    bool
	}{{"0.3.0", "0.2.5", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true}, {"0.2.5", "0.2.5", false}, {"0.2.4", "0.2.5", false}, {"dev", "0.1.0", false}, {"0.3.0", "dev", false}} {
		if MaisNova(c.a, c.b) != c.r {
			t.Errorf("MaisNova(%s, %s) != %v", c.a, c.b, c.r)
		}
	}
}

func TestChaveEmbutida(t *testing.T) {
	if len(ChavePublica()) != ed25519.PublicKeySize {
		t.Fatal("chave pública embutida inválida")
	}
}
