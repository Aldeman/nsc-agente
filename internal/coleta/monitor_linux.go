//go:build linux

package coleta

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func coletoresMonitor() []Coletor {
	if !ModoFirewall() {
		return nil
	}
	return []Coletor{{Tipo: "monitor", Intervalo: time.Minute, Coletar: monitorar, TempoMax: 55 * time.Second}}
}

type resultadoPing struct {
	Enviados  int      `json:"enviados"`
	Recebidos int      `json:"recebidos"`
	Ms        *float64 `json:"ms"`
}
type resultadoTCP struct {
	Porta int      `json:"porta"`
	OK    bool     `json:"ok"`
	Ms    *float64 `json:"ms"`
}
type resultadoHTTP struct {
	Status int      `json:"status"`
	Ms     *float64 `json:"ms"`
	Erro   string   `json:"erro,omitempty"`
}
type resultadoMonitor struct {
	ID   string         `json:"id"`
	Ping *resultadoPing `json:"ping,omitempty"`
	TCP  []resultadoTCP `json:"tcp,omitempty"`
	HTTP *resultadoHTTP `json:"http,omitempty"`
}

var (
	rePacotes = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)
	reRtt     = regexp.MustCompile(`= [\d.]+/([\d.]+)/`)
)

// lerPing interpreta a saída resumida do ping do iputils (-q)
func lerPing(saida string) resultadoPing {
	r := resultadoPing{}
	if m := rePacotes.FindStringSubmatch(saida); m != nil {
		r.Enviados, _ = strconv.Atoi(m[1])
		r.Recebidos, _ = strconv.Atoi(m[2])
	}
	if m := reRtt.FindStringSubmatch(saida); m != nil && r.Recebidos > 0 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			r.Ms = &v
		}
	}
	return r
}

func fazerPing(ctx context.Context, host string) *resultadoPing {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// "--" encerra as opções: o endereço nunca vira parâmetro do ping
	out, _ := exec.CommandContext(c, "ping", "-n", "-q", "-c", "3", "-i", "0.2", "-W", "1", "--", host).CombinedOutput()
	r := lerPing(string(out))
	if r.Enviados == 0 {
		r.Enviados = 3 // não resolveu o nome ou o ping falhou antes de enviar: conta como perda total
	}
	return &r
}

func ms(d time.Duration) *float64 { v := float64(d.Microseconds()) / 1000; return &v }

func fazerTCP(ctx context.Context, host string, porta int) resultadoTCP {
	ini := time.Now()
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
	if err != nil {
		return resultadoTCP{Porta: porta}
	}
	conn.Close()
	return resultadoTCP{Porta: porta, OK: true, Ms: ms(time.Since(ini))}
}

var clienteMonitor = &http.Client{
	Timeout: 8 * time.Second,
	// sistemas internos costumam ter certificado próprio: aqui só importa se responde
	Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

func fazerHTTP(ctx context.Context, url string) *resultadoHTTP {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return &resultadoHTTP{Erro: "URL inválida"}
	}
	req.Header.Set("User-Agent", "NSControl-Monitor/1")
	ini := time.Now()
	resp, err := clienteMonitor.Do(req)
	if err != nil {
		e := err.Error()
		switch {
		case strings.Contains(e, "Timeout") || strings.Contains(e, "deadline"):
			e = "tempo esgotado"
		case strings.Contains(e, "refused"):
			e = "conexão recusada"
		case strings.Contains(e, "no such host"):
			e = "nome não encontrado"
		default:
			e = limitar(e, 120)
		}
		return &resultadoHTTP{Erro: e}
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return &resultadoHTTP{Status: resp.StatusCode, Ms: ms(time.Since(ini))}
}

func checarAlvo(ctx context.Context, a AlvoMonitor) resultadoMonitor {
	r := resultadoMonitor{ID: a.ID}
	if a.Ping {
		r.Ping = fazerPing(ctx, a.Endereco)
	}
	for _, p := range a.Portas {
		r.TCP = append(r.TCP, fazerTCP(ctx, a.Endereco, p))
	}
	if a.URL != "" {
		r.HTTP = fazerHTTP(ctx, a.URL)
	}
	return r
}

// monitorar checa todos os equipamentos em paralelo (até 48 de cada vez) e devolve os resultados
func monitorar(ctx context.Context) (any, error) {
	alvos := alvosMonitor()
	res := make([]resultadoMonitor, len(alvos))
	sem := make(chan struct{}, 48)
	var wg sync.WaitGroup
	for i, a := range alvos {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, a AlvoMonitor) {
			defer wg.Done()
			defer func() { <-sem }()
			res[i] = checarAlvo(ctx, a)
		}(i, a)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("monitoramento passou do tempo: %w", ctx.Err())
	}
	return map[string]any{"resultados": res, "em": time.Now().UTC().Format(time.RFC3339)}, nil
}
