// Pacote cliente: HTTPS com o Central. Confia SÓ na CA interna embutida (nada do repositório do
// sistema, nada de proxy com inspeção) e se apresenta com o certificado da estação.
package cliente

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

//go:embed central-ca.pem
var caCentral []byte

const CentralPadrao = "https://agentes.nscontrol.com.br"

type Cliente struct {
	tls   *tls.Config
	base  string
	host  string
	http  *http.Client
	mu    sync.RWMutex
	cert  *tls.Certificate
	fixos []string // estação isolada: conecta nesses IPs sem depender de DNS
}

// ErroHTTP traz o status e o código do Central ("estacao_removida", "codigo_invalido"…).
type ErroHTTP struct {
	Status   int
	Codigo   string
	Mensagem string
}

func (e *ErroHTTP) Error() string {
	return fmt.Sprintf("Central respondeu %d: %s", e.Status, e.Mensagem)
}

func Novo(base string, cert *tls.Certificate) (*Cliente, error) {
	return NovoComCA(base, caCentral, cert)
}

// NovoComCA: como Novo, com outra CA (testes).
func NovoComCA(base string, caPEM []byte, cert *tls.Certificate) (*Cliente, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("endereço do Central inválido: %q", base)
	}
	raizes := x509.NewCertPool()
	if !raizes.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA embutida inválida")
	}
	c := &Cliente{base: base, host: u.Hostname(), cert: cert}
	var discador net.Dialer
	tr := &http.Transport{
		DialContext: func(ctx context.Context, rede, end string) (net.Conn, error) {
			c.mu.RLock()
			ips := c.fixos
			c.mu.RUnlock()
			if len(ips) == 0 {
				return discador.DialContext(ctx, rede, end)
			}
			_, porta, _ := net.SplitHostPort(end)
			var ultimo error
			for _, ip := range ips {
				conn, err := discador.DialContext(ctx, rede, net.JoinHostPort(ip, porta))
				if err == nil {
					return conn, nil
				}
				ultimo = err
			}
			return nil, ultimo
		},
		Proxy: nil, // direto: o firewall do cliente libera o Central fora do proxy
		TLSClientConfig: &tls.Config{
			RootCAs:    raizes,
			ServerName: u.Hostname(),
			MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				c.mu.RLock()
				defer c.mu.RUnlock()
				if c.cert == nil {
					return &tls.Certificate{}, nil // ativação: ainda sem certificado
				}
				return c.cert, nil
			},
		},
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConns:        2,
	}
	c.http = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	c.tls = tr.TLSClientConfig
	return c, nil
}

// Base e Transporte: o backup (restic) chega ao Central por esta mesma conexão mTLS
func (c *Cliente) Base() string                  { return c.base }
func (c *Cliente) Transporte() http.RoundTripper { return c.http.Transport }

// Host: nome do Central (para o isolamento liberar só ele)
func (c *Cliente) Host() string { return c.host }

// FixarIPs: com a estação isolada não há DNS; o agente conecta direto nesses IPs (o certificado
// continua sendo conferido pelo nome). nil volta ao normal.
func (c *Cliente) FixarIPs(ips []string) {
	c.mu.Lock()
	c.fixos = ips
	c.mu.Unlock()
	c.http.CloseIdleConnections()
}

// TrocarCertificado passa a usar a credencial nova (após renovação) e fecha as conexões antigas.
func (c *Cliente) TrocarCertificado(cert *tls.Certificate) {
	c.mu.Lock()
	c.cert = cert
	c.mu.Unlock()
	c.http.CloseIdleConnections()
}

// Baixar faz GET e copia o corpo para w, sem passar de limite bytes.
func (c *Cliente) Baixar(caminho string, w io.Writer, limite int64) error {
	longo := *c.http
	longo.Timeout = 15 * time.Minute // binário de ~7 MB em link lento
	resp, err := longo.Get(c.base + caminho)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &ErroHTTP{Status: resp.StatusCode, Mensagem: http.StatusText(resp.StatusCode)}
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limite+1))
	if err != nil {
		return err
	}
	if n != limite {
		return fmt.Errorf("tamanho baixado (%d) diferente do esperado (%d)", n, limite)
	}
	return nil
}

// Post envia JSON e decodifica a resposta em saida (se não for nil).
func (c *Cliente) Post(caminho string, corpo, saida any) error {
	b, err := json.Marshal(corpo)
	if err != nil {
		return err
	}
	resp, err := c.http.Post(c.base+caminho, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dados, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Erro, Codigo string }
		_ = json.Unmarshal(dados, &e)
		if e.Erro == "" {
			e.Erro = http.StatusText(resp.StatusCode)
		}
		return &ErroHTTP{Status: resp.StatusCode, Codigo: e.Codigo, Mensagem: e.Erro}
	}
	if saida != nil && len(dados) > 0 {
		return json.Unmarshal(dados, saida)
	}
	return nil
}

// WebSocket com o Central (sinal e acesso remoto): mesma CA e mesmo certificado do resto; estação
// isolada conecta pelo IP fixo do Central, com o nome certo no TLS e no Host
func (c *Cliente) WebSocket(caminho string) (*websocket.Conn, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	porta := u.Port()
	if porta == "" {
		porta = "443"
	}
	u.Scheme, u.Path = "wss", caminho
	cfg, err := websocket.NewConfig(u.String(), "https://"+u.Host)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	alvos := append([]string{}, c.fixos...)
	c.mu.RUnlock()
	if len(alvos) == 0 {
		alvos = []string{c.host}
	}
	d := &net.Dialer{Timeout: 20 * time.Second}
	var ultimo error
	for _, a := range alvos {
		conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(a, porta), c.tls.Clone())
		if err != nil {
			ultimo = err
			continue
		}
		ws, err := websocket.NewClient(cfg, conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return ws, nil
	}
	return nil, ultimo
}
