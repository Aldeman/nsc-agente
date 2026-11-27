//go:build linux

package coleta

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Modo firewall: o agente instalado num NSControl lê a API LOCAL com uma chave de agente e manda o
// resultado ao Central. Só GET em 127.0.0.1, só nas rotas do plano assinado que o Central manda
// (PlanoFirewall) — o agente nunca altera a configuração do firewall (decisão de 25/11: o Central não
// configura firewall remotamente). Quem interpreta as respostas é o Central.

func tokenFirewall() string {
	if PastaAgente == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(PastaAgente, "firewall-token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ModoFirewall: há chave da API local → este agente está num firewall NSControl
func ModoFirewall() bool { return tokenFirewall() != "" }

func coletoresFirewall() []Coletor {
	if !ModoFirewall() {
		return nil
	}
	return []Coletor{{Tipo: "firewall", Intervalo: time.Minute, Coletar: firewall, TempoMax: 2 * time.Minute}}
}

var clienteLocal = &http.Client{
	Timeout: 40 * time.Second,
	// certificado autoassinado do próprio firewall; a conexão é só com 127.0.0.1 (PlanoFirewall.Validar)
	Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

func getLocal(ctx context.Context, base, token, rota string) (any, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+rota, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := clienteLocal.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var v any
	return v, json.Unmarshal(b, &v)
}

// helpers para ler o JSON genérico sem quebrar se um campo mudar
func mapa(v any) map[string]any { m, _ := v.(map[string]any); return m }
func lista(v any) []any         { l, _ := v.([]any); return l }

func firewall(ctx context.Context) (any, error) {
	p, err := planoFirewall()
	if err != nil {
		return nil, err
	}
	token := tokenFirewall()
	bruto := map[string]any{}
	erros := []string{}
	for _, rota := range p.API.Rotas {
		v, err := getLocal(ctx, p.API.Base, token, rota)
		if err != nil {
			erros = append(erros, rota+": "+limitar(err.Error(), 200))
			continue
		}
		bruto[rota] = mascarar(v, p.API.Campos[rota])
	}
	if len(bruto) == 0 {
		return nil, fmt.Errorf("API local não respondeu: %s", strings.Join(erros, "; "))
	}
	r := map[string]any{"bruto": bruto, "erros": erros}
	// aparelhos da rede local: vizinhos (IP+MAC) que a máquina vê agora, com o nome do DHCP
	// (o Central tira os das interfaces de internet)
	if vz := vizinhos(ctx); vz != nil {
		r["rede_local"] = vz
	}
	return r, nil
}

// vizinhos lê a tabela de vizinhos do kernel (só leitura) e junta o nome do aparelho pelo DHCP
func vizinhos(ctx context.Context) []any {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ip", "-4", "-j", "neigh", "show").Output()
	if err != nil {
		return nil
	}
	var l []struct {
		Dst    string   `json:"dst"`
		Dev    string   `json:"dev"`
		Lladdr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if json.Unmarshal(out, &l) != nil {
		return nil
	}
	nomes := nomesDHCP()
	r := []any{}
	for _, n := range l {
		if n.Lladdr == "" || strings.HasPrefix(n.Dev, "tun") || strings.HasPrefix(n.Dev, "lo") {
			continue
		}
		estado := strings.Join(n.State, ",")
		if strings.Contains(estado, "FAILED") || strings.Contains(estado, "INCOMPLETE") {
			continue
		}
		mac := strings.ToLower(n.Lladdr)
		r = append(r, map[string]any{"ip": n.Dst, "mac": mac, "interface": n.Dev, "nome": nomes[mac], "estado": strings.ToLower(estado)})
		if len(r) >= 2000 {
			break
		}
	}
	return r
}

// nomesDHCP: MAC → client-hostname das concessões do isc-dhcp-server (a última vale)
func nomesDHCP() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile("/var/lib/dhcp/dhcpd.leases")
	if err != nil || len(b) > 64<<20 {
		return m
	}
	var mac, nome string
	for _, linha := range strings.Split(string(b), "\n") {
		linha = strings.TrimSpace(linha)
		switch {
		case strings.HasPrefix(linha, "lease "):
			mac, nome = "", ""
		case strings.HasPrefix(linha, "hardware ethernet "):
			mac = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(linha, "hardware ethernet "), ";"))
		case strings.HasPrefix(linha, "client-hostname "):
			nome = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(linha, "client-hostname "), ";"), `"`)
		case linha == "}":
			if mac != "" && nome != "" {
				m[mac] = limitar(nome, 100)
			}
		}
	}
	return m
}
