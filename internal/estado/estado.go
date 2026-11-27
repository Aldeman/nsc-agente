// Pacote estado: o que o agente guarda em disco — identidade da estação, chave, certificado e
// os hashes das últimas coletas aceitas pelo Central.
package estado

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

type Estado struct {
	mu      sync.Mutex
	Pasta   string            `json:"-"`
	Central string            `json:"central"`
	Estacao string            `json:"estacao"`
	Enviado map[string]string `json:"enviado"` // tipo de coleta → hash aceito pelo Central
	// atualização em andamento (a versão nova ainda não confirmou no Central)
	Pendente    *Pendente `json:"pendente,omitempty"`
	UltimaFalha string    `json:"ultimaFalha,omitempty"`
	// comandos já executados (impede repetir) e último evento de segurança enviado
	ComandosVistos   []string `json:"comandosVistos,omitempty"`
	UltimoEvento     uint64   `json:"ultimoEvento,omitempty"`
	EventosIniciados bool     `json:"eventosIniciados,omitempty"`
	// EDR ligado pela política da empresa (comando edr.politica)
	EDR bool `json:"edr,omitempty"`
	// exceções do EDR vindas do Central ("não alertar de novo") e o hash da lista
	EDRExcecoes     []ExcecaoEDR `json:"edrExcecoes,omitempty"`
	EDRExcecoesHash string       `json:"edrExcecoesHash,omitempty"`
	// outros canais de evento (usb, edr…): último EventRecordID enviado
	Canais map[string]uint64 `json:"canais,omitempty"`
}

// Canal devolve o último registro enviado do canal e se ele já foi iniciado
func (e *Estado) Canal(nome string) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.Canais[nome]
	return v, ok
}

type ExcecaoEDR struct {
	Regra    string `json:"regra"`
	Programa string `json:"programa"`
}

func (e *Estado) DefinirExcecoes(hash string, itens []ExcecaoEDR) {
	e.mu.Lock()
	e.EDRExcecoes, e.EDRExcecoesHash = itens, hash
	e.mu.Unlock()
	_ = e.Salvar()
}

func (e *Estado) Excecoes() (string, []ExcecaoEDR) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.EDRExcecoesHash, append([]ExcecaoEDR(nil), e.EDRExcecoes...)
}

func (e *Estado) DefinirEDR(ligado bool) {
	e.mu.Lock()
	e.EDR = ligado
	e.mu.Unlock()
	_ = e.Salvar()
}

func (e *Estado) EDRLigado() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.EDR
}

func (e *Estado) MarcarCanal(nome string, ultimo uint64) {
	e.mu.Lock()
	if e.Canais == nil {
		e.Canais = map[string]uint64{}
	}
	e.Canais[nome] = ultimo
	e.mu.Unlock()
	_ = e.Salvar()
}

func (e *Estado) ComandoVisto(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range e.ComandosVistos {
		if x == id {
			return true
		}
	}
	return false
}

func (e *Estado) MarcarComando(id string) {
	e.mu.Lock()
	e.ComandosVistos = append(e.ComandosVistos, id)
	if len(e.ComandosVistos) > 200 {
		e.ComandosVistos = e.ComandosVistos[len(e.ComandosVistos)-200:]
	}
	e.mu.Unlock()
	_ = e.Salvar()
}

func (e *Estado) MarcarEventos(ultimo uint64) {
	e.mu.Lock()
	e.UltimoEvento, e.EventosIniciados = ultimo, true
	e.mu.Unlock()
	_ = e.Salvar()
}

type Pendente struct {
	De         string `json:"de"`
	Para       string `json:"para"`
	Em         string `json:"em"`
	Tentativas int    `json:"tentativas"`
}

func (e *Estado) caminho(n string) string { return filepath.Join(e.Pasta, n) }

// Abrir lê o estado da pasta (criando-a protegida, se preciso).
func Abrir(pasta string) (*Estado, error) {
	if err := prepararPasta(pasta); err != nil {
		return nil, err
	}
	e := &Estado{Pasta: pasta, Enviado: map[string]string{}}
	b, err := os.ReadFile(e.caminho("estado.json"))
	if errors.Is(err, os.ErrNotExist) {
		return e, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, e); err != nil {
		return nil, err
	}
	if e.Enviado == nil {
		e.Enviado = map[string]string{}
	}
	return e, nil
}

func (e *Estado) Ativado() bool {
	_, err := os.Stat(e.caminho("certificado.pem"))
	return e.Estacao != "" && err == nil
}

func (e *Estado) Salvar() error {
	e.mu.Lock()
	b, err := json.MarshalIndent(e, "", "  ")
	e.mu.Unlock()
	if err != nil {
		return err
	}
	return gravarAtomico(e.caminho("estado.json"), b)
}

func (e *Estado) MarcarEnviado(tipo, hash string) {
	e.mu.Lock()
	e.Enviado[tipo] = hash
	e.mu.Unlock()
	_ = e.Salvar()
}

func (e *Estado) HashEnviado(tipo string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Enviado[tipo]
}

// NovaChaveECSR gera um par ECDSA P-256 e o CSR correspondente. A chave privada nunca sai da máquina.
func NovaChaveECSR() (*ecdsa.PrivateKey, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "nsc-agente"},
	}, k)
	if err != nil {
		return nil, nil, err
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// GuardarCredencial grava chave + certificado (troca atômica: nunca fica meio par em disco).
func (e *Estado) GuardarCredencial(k *ecdsa.PrivateKey, certPEM []byte) error {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	if _, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		return err
	}
	if err := gravarAtomico(e.caminho("chave.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		return err
	}
	return gravarAtomico(e.caminho("certificado.pem"), certPEM)
}

func (e *Estado) Credencial() (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(e.caminho("certificado.pem"), e.caminho("chave.pem"))
	if err != nil {
		return nil, err
	}
	c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
	return &c, nil
}

func gravarAtomico(caminho string, b []byte) error {
	tmp := caminho + ".novo"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, caminho)
}
