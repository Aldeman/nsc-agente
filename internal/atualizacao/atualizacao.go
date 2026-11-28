// Pacote atualizacao: o agente se atualiza sozinho, mas só com versão assinada pela chave da
// NSControl, que fica na máquina de build — nunca no Central. Quem tomar o Central consegue no
// máximo repetir um manifesto já assinado; não consegue empurrar binário próprio nem versão antiga.
package atualizacao

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"nscontrol.com.br/agente/internal/estado"
)

//go:embed chave-publica.txt
var chavePublicaB64 string

// ErrReiniciar: o executável novo está no lugar; o processo deve sair com erro para o
// gerenciador de serviços (SCM / systemd) subir a versão nova.
var ErrReiniciar = errors.New("versão nova instalada; reiniciando")

// ErrTransitorio: falha de rede ou de disco durante a troca (ex.: notebook suspenso no meio do
// download). Vale tentar de novo logo; manifesto ou binário que não conferem, não.
var ErrTransitorio = errors.New("falha temporária")

const tamanhoMax = 64 << 20
const tentativasMax = 3

type Arquivo struct {
	Arquivo string `json:"arquivo"`
	SHA256  string `json:"sha256"`
	Tamanho int64  `json:"tamanho"`
}

type Manifesto struct {
	Produto   string             `json:"produto"`
	Versao    string             `json:"versao"`
	EmitidoEm string             `json:"emitidoEm"`
	Arquivos  map[string]Arquivo `json:"arquivos"`
}

// Oferta: o manifesto exatamente como foi assinado (base64) e a assinatura.
type Oferta struct {
	Manifesto  string `json:"manifesto"`
	Assinatura string `json:"assinatura"`
}

type Baixador interface {
	Baixar(caminho string, w io.Writer, limite int64) error
}

func ChavePublica() ed25519.PublicKey {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(chavePublicaB64))
	return ed25519.PublicKey(b)
}

// Verificar confere a assinatura e devolve o manifesto.
func Verificar(o Oferta, chave ed25519.PublicKey) (*Manifesto, error) {
	corpo, err := base64.StdEncoding.DecodeString(o.Manifesto)
	if err != nil {
		return nil, fmt.Errorf("manifesto ilegível")
	}
	sig, err := base64.StdEncoding.DecodeString(o.Assinatura)
	if err != nil || len(chave) != ed25519.PublicKeySize || !ed25519.Verify(chave, corpo, sig) {
		return nil, fmt.Errorf("assinatura do manifesto inválida")
	}
	var m Manifesto
	if err := json.Unmarshal(corpo, &m); err != nil || m.Produto != "nsc-agente" {
		return nil, fmt.Errorf("manifesto inválido")
	}
	return &m, nil
}

func partes(v string) ([3]int, bool) {
	var r [3]int
	c := strings.Split(v, ".")
	if len(c) != 3 {
		return r, false
	}
	for i, s := range c {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return r, false
		}
		r[i] = n
	}
	return r, true
}

// MaisNova: a > b (semver x.y.z); versão fora do padrão (ex.: "dev") nunca é mais nova nem atualizada.
func MaisNova(a, b string) bool {
	x, ok1 := partes(a)
	y, ok2 := partes(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// Aplicar baixa, confere e coloca a versão nova no lugar de exe. Devolve ErrReiniciar se trocou.
func Aplicar(o Oferta, chave ed25519.PublicKey, versaoAtual, exe string, b Baixador, est *estado.Estado) (*Manifesto, error) {
	m, err := Verificar(o, chave)
	if err != nil {
		return nil, err
	}
	if !MaisNova(m.Versao, versaoAtual) {
		return m, fmt.Errorf("versão oferecida %s não é mais nova que %s", m.Versao, versaoAtual)
	}
	arq, ok := m.Arquivos[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok || arq.Tamanho <= 0 || arq.Tamanho > tamanhoMax || strings.ContainsAny(arq.Arquivo, `/\`) {
		return m, fmt.Errorf("manifesto sem arquivo válido para %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	novo := exe + ".novo"
	f, err := os.OpenFile(novo, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return m, fmt.Errorf("%w: %v", ErrTransitorio, err)
	}
	h := sha256.New()
	err = b.Baixar("/v1/agente/"+arq.Arquivo, io.MultiWriter(f, h), arq.Tamanho)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		err = fmt.Errorf("%w: %v", ErrTransitorio, err)
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != arq.SHA256 {
		err = fmt.Errorf("SHA-256 do binário não confere com o manifesto")
	}
	if err != nil {
		os.Remove(novo)
		return m, err
	}

	// troca: atual → .anterior, novo → atual (renomear o executável em uso é permitido no Windows e no Linux)
	anterior := exe + ".anterior"
	os.Remove(anterior)
	if err := os.Rename(exe, anterior); err != nil {
		os.Remove(novo)
		return m, fmt.Errorf("%w: %v", ErrTransitorio, err)
	}
	if err := os.Rename(novo, exe); err != nil {
		os.Rename(anterior, exe)
		return m, fmt.Errorf("%w: %v", ErrTransitorio, err)
	}
	est.Pendente = &estado.Pendente{De: versaoAtual, Para: m.Versao, Em: time.Now().Format(time.RFC3339)}
	if err := est.Salvar(); err != nil {
		return m, err
	}
	return m, ErrReiniciar
}

// AoIniciar roda logo na partida, antes de qualquer coisa arriscada. Se esta é a versão nova e ela
// já tentou subir tentativasMax vezes sem confirmar no Central, volta para a anterior.
// Devolve true quando reverteu (o processo deve sair para o serviço subir a anterior).
func AoIniciar(est *estado.Estado, versao, exe string) (bool, error) {
	p := est.Pendente
	if p == nil {
		return false, nil
	}
	if versao != p.Para { // já é a anterior (reverteu) ou outra instalação manual
		est.Pendente = nil
		return false, est.Salvar()
	}
	p.Tentativas++
	if p.Tentativas <= tentativasMax {
		return false, est.Salvar()
	}
	anterior := exe + ".anterior"
	if _, err := os.Stat(anterior); err != nil {
		est.Pendente = nil
		return false, est.Salvar()
	}
	os.Remove(exe + ".falhou")
	if err := os.Rename(exe, exe+".falhou"); err != nil {
		return false, err
	}
	if err := os.Rename(anterior, exe); err != nil {
		os.Rename(exe+".falhou", exe)
		return false, err
	}
	est.Pendente = nil
	est.UltimaFalha = fmt.Sprintf("versão %s não confirmou em %d partidas; voltei para %s", p.Para, tentativasMax, p.De)
	return true, est.Salvar()
}

// Confirmar: a versão nova falou com o Central; a anterior pode ir embora.
func Confirmar(est *estado.Estado, versao, exe string) (string, bool) {
	p := est.Pendente
	if p == nil || p.Para != versao {
		return "", false
	}
	est.Pendente = nil
	_ = est.Salvar()
	os.Remove(exe + ".anterior")
	os.Remove(exe + ".falhou")
	return p.De, true
}
