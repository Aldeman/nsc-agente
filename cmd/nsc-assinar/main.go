// nsc-assinar — assina o manifesto de atualização do agente. Roda SÓ na máquina de build;
// a chave privada nunca vai para o Central.
//
//	nsc-assinar gerar-chave <arquivo.pem>                 cria a chave Ed25519 e mostra a pública
//	nsc-assinar manifesto <chave.pem> <versão> <pasta>    gera <pasta>/manifesto.json e manifesto.sig
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type arquivo struct {
	Arquivo string `json:"arquivo"`
	SHA256  string `json:"sha256"`
	Tamanho int64  `json:"tamanho"`
}

var alvos = map[string]string{
	"windows/amd64": "nsc-agente-windows-amd64.exe",
	"linux/amd64":   "nsc-agente-linux-amd64",
}

func main() {
	if err := rodar(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func rodar(a []string) error {
	switch {
	case len(a) == 2 && a[0] == "gerar-chave":
		if _, err := os.Stat(a[1]); err == nil {
			return fmt.Errorf("%s já existe; não sobrescrevo chave", a[1])
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(priv)
		if err := os.WriteFile(a[1], pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return nil
	case len(a) == 4 && a[0] == "manifesto":
		b, err := os.ReadFile(a[1])
		if err != nil {
			return err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return fmt.Errorf("chave ilegível")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return fmt.Errorf("a chave não é Ed25519")
		}
		m := map[string]any{"produto": "nsc-agente", "versao": a[2], "emitidoEm": time.Now().UTC().Format(time.RFC3339)}
		arqs := map[string]arquivo{}
		for alvo, nome := range alvos {
			f, err := os.Open(filepath.Join(a[3], nome))
			if err != nil {
				return err
			}
			h := sha256.New()
			n, err := io.Copy(h, f)
			f.Close()
			if err != nil {
				return err
			}
			arqs[alvo] = arquivo{Arquivo: nome, SHA256: hex.EncodeToString(h.Sum(nil)), Tamanho: n}
		}
		m["arquivos"] = arqs
		corpo, _ := json.Marshal(m)
		sig := ed25519.Sign(priv, corpo)
		if err := os.WriteFile(filepath.Join(a[3], "manifesto.json"), corpo, 0o644); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(a[3], "manifesto.sig"), []byte(base64.StdEncoding.EncodeToString(sig)), 0o644)
	}
	return fmt.Errorf("uso: gerar-chave <arquivo> | manifesto <chave> <versão> <pasta>")
}
