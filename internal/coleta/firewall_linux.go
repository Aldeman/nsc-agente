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
	"strconv"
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
	if l := interfacesRede(); len(l) > 0 {
		r["interfaces"] = l
	}
	if a := proxyAgora(ctx, p); a != nil {
		r["agora"] = a
	}
	return r, nil
}

// interfacesRede: contadores de bytes de cada interface (kernel, só leitura) para o Monitoramento da
// Rede do Central, que calcula os Mbps pela diferença entre um minuto e o seguinte
func interfacesRede() []map[string]any {
	l, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	ler := func(n, arq string) string {
		b, _ := os.ReadFile(filepath.Join("/sys/class/net", n, arq))
		return strings.TrimSpace(string(b))
	}
	var r []map[string]any
	for _, e := range l {
		n := e.Name()
		if n == "lo" || strings.HasPrefix(n, "ifb") || len(r) >= 40 {
			continue
		}
		rx, err1 := strconv.ParseUint(ler(n, "statistics/rx_bytes"), 10, 64)
		tx, err2 := strconv.ParseUint(ler(n, "statistics/tx_bytes"), 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		r = append(r, map[string]any{"nome": n, "rx": rx, "tx": tx, "estado": ler(n, "operstate")})
	}
	return r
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

// GravarLocal: POST/DELETE numa rota de escrita do plano (isolamento e identidades). Só estas: o
// comando decide a rota; o corpo é montado pelo laço com campos validados.
func GravarLocal(ctx context.Context, qual, metodo, sufixo string, corpo any) (string, error) {
	p, err := planoFirewall()
	if err != nil {
		return "", err
	}
	rota := map[string]string{"isolamentos": p.API.Escrita.Isolamentos, "identidades": p.API.Escrita.Identidades}[qual]
	if rota == "" {
		return "", fmt.Errorf("o plano do Central não traz a rota de %s", qual)
	}
	if metodo != http.MethodPost && metodo != http.MethodDelete {
		return "", fmt.Errorf("método não permitido")
	}
	var b []byte
	if corpo != nil {
		b, _ = json.Marshal(corpo)
	}
	req, _ := http.NewRequestWithContext(ctx, metodo, p.API.Base+rota+sufixo, strings.NewReader(string(b)))
	req.Header.Set("Authorization", "Bearer "+tokenFirewall())
	req.Header.Set("Content-Type", "application/json")
	resp, err := clienteLocal.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	r, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, limitar(string(r), 300))
	}
	// NSControl sem a rota responde a página da tela (HTML) com 200: não é sucesso
	if !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		return "", fmt.Errorf("este NSControl não tem a rota %s (atualize para a versão 4.0.110 ou mais nova)", rota)
	}
	return limitar(string(r), 500), nil
}
