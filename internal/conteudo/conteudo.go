// Pacote conteudo: o que o agente usa mas NÃO traz no código — regras do EDR, configuração do Sysmon
// e o plano de leitura do firewall. O Central manda tudo num pacote só, assinado (Ed25519) com a mesma
// chave dos comandos; o agente confere a assinatura, guarda no disco (para subir sem o Central) e
// aplica. A assinatura cobre um prefixo próprio: um comando assinado nunca passa por conteúdo e
// vice-versa.
package conteudo

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"nscontrol.com.br/agente/internal/coleta"
	"nscontrol.com.br/agente/internal/edr"
)

const prefixo = "nsc-conteudo-v1\n"

const arquivo = "conteudo.json"

// Assinado: como vem do Central e como fica no disco
type Assinado struct {
	Corpo      string `json:"corpo"`      // JSON do Conteudo, em base64
	Assinatura string `json:"assinatura"` // Ed25519 de prefixo+corpo, em base64
}

type Conteudo struct {
	Versao int `json:"versao"`
	EDR    struct {
		Regras map[string]string `json:"regras"` // nome do arquivo → YAML Sigma
		Sysmon string            `json:"sysmon"` // configuração XML do Sysmon
		Iscas  *edr.ConfigIscas  `json:"iscas"`  // arquivos-isca contra ransomware
	} `json:"edr"`
	Firewall *coleta.PlanoFirewall `json:"firewall"`

	Aviso string `json:"-"` // parte descartada na verificação (o resto vale)
	hash  string
}

// Hash: SHA-256 do corpo (é o que o agente informa no check-in para o Central saber se precisa mandar)
func (c *Conteudo) Hash() string { return c.hash }

// Verificar confere a assinatura e o formato; nada é aplicado antes disso
func Verificar(a Assinado, chave ed25519.PublicKey) (*Conteudo, error) {
	corpo, err := base64.StdEncoding.DecodeString(a.Corpo)
	if err != nil {
		return nil, fmt.Errorf("conteúdo ilegível")
	}
	sig, err := base64.StdEncoding.DecodeString(a.Assinatura)
	if err != nil || !ed25519.Verify(chave, append([]byte(prefixo), corpo...), sig) {
		return nil, fmt.Errorf("assinatura do conteúdo inválida")
	}
	var c Conteudo
	if err := json.Unmarshal(corpo, &c); err != nil {
		return nil, fmt.Errorf("conteúdo inválido: %w", err)
	}
	if c.Versao != 1 {
		return nil, fmt.Errorf("versão do conteúdo não suportada: %d", c.Versao)
	}
	if c.EDR.Iscas != nil {
		if err := c.EDR.Iscas.Validar(); err != nil {
			return nil, err
		}
	}
	if c.Firewall != nil {
		// plano do firewall estranho não derruba o EDR: descarta só o plano
		if err := c.Firewall.Validar(); err != nil {
			c.Firewall, c.Aviso = nil, err.Error()
		}
	}
	h := sha256.Sum256(corpo)
	c.hash = hex.EncodeToString(h[:])
	return &c, nil
}

// Aplicar compila as regras e troca a configuração do Sysmon e o plano do firewall. Devolve as regras
// compiladas (o laço monta o motor do EDR com elas).
func Aplicar(c *Conteudo) ([]*edr.Regra, error) {
	arqs := map[string][]byte{}
	for n, y := range c.EDR.Regras {
		arqs[n] = []byte(y)
	}
	regras, err := edr.CompilarRegras(arqs)
	if err != nil {
		return nil, fmt.Errorf("regras do EDR: %w", err)
	}
	edr.DefinirConfigSysmon([]byte(c.EDR.Sysmon))
	coleta.DefinirPlanoFirewall(c.Firewall)
	return regras, nil
}

// Guardar grava o conteúdo assinado na pasta do agente (troca atômica)
func Guardar(pasta string, a Assinado) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tmp := filepath.Join(pasta, arquivo+".novo")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(pasta, arquivo))
}

// Carregar lê e confere o conteúdo guardado (os.ErrNotExist = ainda não recebido)
func Carregar(pasta string, chave ed25519.PublicKey) (*Conteudo, error) {
	b, err := os.ReadFile(filepath.Join(pasta, arquivo))
	if err != nil {
		return nil, err
	}
	var a Assinado
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("conteúdo guardado ilegível")
	}
	return Verificar(a, chave)
}
