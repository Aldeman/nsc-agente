//go:build linux

package coleta

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var clienteLoki = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}

// lokiGet consulta o Loki local do endereço do plano (PlanoFirewall.Validar: só 127.0.0.1)
func lokiGet(ctx context.Context, rota string, q url.Values) (map[string]any, error) {
	p, err := planoFirewall()
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.Loki.Base+rota+"?"+q.Encode(), nil)
	resp, err := clienteLoki.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Loki HTTP %d: %s", resp.StatusCode, limitar(string(b), 200))
	}
	var v map[string]any
	return v, json.Unmarshal(b, &v)
}

// texto dentro de "..." no LogQL
func logqlStr(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) }

// seletor do log do proxy para o termo, pelo modelo do plano (o termo já foi validado pelo formato do campo)
func seletorProxy(p *PlanoFirewall, c Consulta) string {
	m := p.Loki.Seletores[c.Campo]
	if m == "" {
		return ""
	}
	return strings.NewReplacer("{termo_re}", logqlStr(regexp.QuoteMeta(c.Termo)), "{termo}", c.Termo).Replace(m)
}

func consultaProxy(ctx context.Context, c Consulta, desde, ate time.Time) (map[string]any, error) {
	p, err := planoFirewall()
	if err != nil {
		return nil, err
	}
	sel := seletorProxy(p, c)
	if sel == "" {
		return nil, fmt.Errorf("proxy não consulta por %s", c.Campo)
	}
	type agg struct{ req, blk, bytes float64 }
	sites := map[string]*agg{}
	quem := map[string]float64{} // usuário | IP
	var total, bloqueados float64
	por := p.Loki.Consulta.QuemPor[c.Campo]
	if por == "" {
		por = "user"
	}
	modelo := func(m, janela string) string {
		return strings.NewReplacer("{sel}", sel, "{janela}", janela, "{por}", por).Replace(m)
	}
	for s := desde; s.Before(ate); s = s.Add(time.Hour) {
		e := s.Add(time.Hour)
		if e.After(ate) {
			e = ate
		}
		janela := fmt.Sprintf("[%ds]", int(e.Sub(s).Seconds()))
		q := url.Values{"time": {strconv.FormatInt(e.Unix(), 10)}}
		q.Set("query", modelo(p.Loki.Consulta.PorSite, janela))
		v, err := lokiGet(ctx, "query", q)
		if err != nil {
			return nil, err
		}
		for _, x := range lista(mapa(v["data"])["result"]) {
			m := mapa(x)
			met := mapa(m["metric"])
			n, _ := strconv.ParseFloat(fmt.Sprint(lista(m["value"])[1]), 64)
			h := fmt.Sprint(met["host"])
			if sites[h] == nil {
				sites[h] = &agg{}
			}
			sites[h].req += n
			total += n
			if met["status"] == "403" {
				sites[h].blk += n
				bloqueados += n
			}
		}
		q.Set("query", modelo(p.Loki.Consulta.Bytes, janela))
		if v, err := lokiGet(ctx, "query", q); err == nil {
			for _, x := range lista(mapa(v["data"])["result"]) {
				m := mapa(x)
				h := fmt.Sprint(mapa(m["metric"])["host"])
				n, _ := strconv.ParseFloat(fmt.Sprint(lista(m["value"])[1]), 64)
				if sites[h] != nil {
					sites[h].bytes += n
				}
			}
		}
		q.Set("query", modelo(p.Loki.Consulta.Quem, janela))
		if v, err := lokiGet(ctx, "query", q); err == nil {
			for _, x := range lista(mapa(v["data"])["result"]) {
				m := mapa(x)
				met := mapa(m["metric"])
				n, _ := strconv.ParseFloat(fmt.Sprint(lista(m["value"])[1]), 64)
				chave := fmt.Sprint(met["user"])
				if c.Campo != "ip" {
					chave += " | " + fmt.Sprint(met["ip"])
				}
				quem[chave] += n
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	type linhaSite struct {
		Site      string  `json:"site"`
		Acessos   float64 `json:"acessos"`
		Bloqueios float64 `json:"bloqueios"`
		Bytes     float64 `json:"bytes"`
	}
	var ls []linhaSite
	for h, a := range sites {
		ls = append(ls, linhaSite{h, a.req, a.blk, a.bytes})
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].Acessos > ls[j].Acessos })
	if len(ls) > 100 {
		ls = ls[:100]
	}
	type linhaQuem struct {
		Quem    string  `json:"quem"`
		Acessos float64 `json:"acessos"`
	}
	var lq []linhaQuem
	for k, n := range quem {
		lq = append(lq, linhaQuem{k, n})
	}
	sort.Slice(lq, func(i, j int) bool { return lq[i].Acessos > lq[j].Acessos })
	if len(lq) > 50 {
		lq = lq[:50]
	}
	// últimos acessos (linhas cruas)
	q := url.Values{"query": {sel}, "limit": {strconv.Itoa(c.Limite)}, "direction": {"backward"},
		"start": {strconv.FormatInt(desde.UnixNano(), 10)}, "end": {strconv.FormatInt(ate.UnixNano(), 10)}}
	var ultimos []map[string]any
	if v, err := lokiGet(ctx, "query_range", q); err == nil {
		for _, x := range lista(mapa(v["data"])["result"]) {
			st := mapa(mapa(x)["stream"])
			for _, y := range lista(mapa(x)["values"]) {
				par := lista(y)
				if len(par) < 2 {
					continue
				}
				ns, _ := strconv.ParseInt(fmt.Sprint(par[0]), 10, 64)
				f := strings.Split(fmt.Sprint(par[1]), "\t")
				campo := func(i int) string {
					if i < len(f) {
						return f[i]
					}
					return ""
				}
				bytes, _ := strconv.ParseFloat(fmt.Sprint(st["size"]), 64)
				ultimos = append(ultimos, map[string]any{"em": time.Unix(0, ns).Format(time.RFC3339), "usuario": campo(p.Loki.Colunas.Usuario), "ip": campo(p.Loki.Colunas.IP),
					"site": st["host"], "url": limitar(campo(p.Loki.Colunas.URL), 300), "bloqueado": st["status"] == "403", "bytes": bytes, "perfil": st["group"]})
			}
		}
	}
	sort.Slice(ultimos, func(i, j int) bool { return fmt.Sprint(ultimos[i]["em"]) > fmt.Sprint(ultimos[j]["em"]) })
	if len(ultimos) > c.Limite {
		ultimos = ultimos[:c.Limite]
	}
	return map[string]any{"total": total, "bloqueados": bloqueados, "sites": ls, "quem": lq, "ultimos": ultimos}, nil
}

// IDS: alertas do Suricata envolvendo o IP (eve.json de hoje e o de ontem, sem os .gz)
func consultaIDS(c Consulta, desde, ate time.Time) ([]map[string]any, error) {
	if c.Campo != "ip" {
		return nil, fmt.Errorf("IDS só consulta por IP")
	}
	alvo := `"` + c.Termo + `"`
	var r []map[string]any
	for _, arq := range []string{"/var/log/suricata/eve.json.1", "/var/log/suricata/eve.json"} {
		f, err := os.Open(arq)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			l := sc.Bytes()
			if !strings.Contains(string(l), `"event_type":"alert"`) || !strings.Contains(string(l), alvo) {
				continue
			}
			var e struct {
				Timestamp string `json:"timestamp"`
				Src       string `json:"src_ip"`
				SrcPort   int    `json:"src_port"`
				Dst       string `json:"dest_ip"`
				DstPort   int    `json:"dest_port"`
				Proto     string `json:"proto"`
				Iface     string `json:"in_iface"`
				Alert     struct {
					Action    string `json:"action"`
					Signature string `json:"signature"`
					Category  string `json:"category"`
					Severity  int    `json:"severity"`
				} `json:"alert"`
			}
			if json.Unmarshal(l, &e) != nil || (e.Src != c.Termo && e.Dst != c.Termo) {
				continue
			}
			t, err := time.Parse("2006-01-02T15:04:05.999999-0700", e.Timestamp)
			if err != nil || t.Before(desde) || t.After(ate) {
				continue
			}
			r = append(r, map[string]any{"em": t.Format(time.RFC3339), "origem": fmt.Sprintf("%s:%d", e.Src, e.SrcPort), "destino": fmt.Sprintf("%s:%d", e.Dst, e.DstPort),
				"protocolo": e.Proto, "interface": e.Iface, "assinatura": e.Alert.Signature, "categoria": e.Alert.Category,
				"severidade": e.Alert.Severity, "acao": e.Alert.Action})
			if len(r) > 5*c.Limite {
				r = r[len(r)-c.Limite:] // guarda os mais recentes sem crescer sem limite
			}
		}
		f.Close()
	}
	if len(r) > c.Limite {
		r = r[len(r)-c.Limite:]
	}
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 { // mais recentes primeiro
		r[i], r[j] = r[j], r[i]
	}
	return r, nil
}

var reConntrack = regexp.MustCompile(`^(\w+)\s+\d+\s+\d+\s+(?:([A-Z_]+)\s+)?src=(\S+) dst=(\S+)(?: sport=(\d+) dport=(\d+))?.*?bytes=(\d+)`)

// conexões abertas agora (conntrack), saindo de ou chegando ao IP
func consultaConexoes(ctx context.Context, c Consulta) ([]map[string]any, error) {
	if c.Campo != "ip" {
		return nil, fmt.Errorf("conexões só por IP")
	}
	var r []map[string]any
	for _, dir := range []string{"-s", "-d"} {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		out, _ := exec.CommandContext(cctx, "conntrack", "-L", dir, c.Termo).Output()
		cancel()
		for _, l := range strings.Split(string(out), "\n") {
			m := reConntrack.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			b, _ := strconv.ParseInt(m[7], 10, 64)
			r = append(r, map[string]any{"protocolo": m[1], "estado": strings.ToLower(m[2]), "origem": m[3], "destino": m[4], "portaDestino": m[6], "bytes": b})
			if len(r) >= c.Limite {
				return r, nil
			}
		}
	}
	return r, nil
}

// DHCP: concessões do IP ou do MAC (quem teve o endereço e quando)
func consultaDHCP(c Consulta) ([]map[string]any, error) {
	if c.Campo != "ip" && c.Campo != "mac" {
		return nil, fmt.Errorf("DHCP consulta por IP ou MAC")
	}
	b, err := os.ReadFile("/var/lib/dhcp/dhcpd.leases")
	if err != nil {
		return nil, nil
	}
	var r []map[string]any
	var atual map[string]any
	data := func(l, prefixo string) string { // "starts 4 2026/11/26 18:20:01;" (UTC)
		p := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(l, prefixo), ";"))
		if len(p) < 3 {
			return ""
		}
		t, err := time.Parse("2006/01/02 15:04:05", p[1]+" "+p[2])
		if err != nil {
			return ""
		}
		return t.Format(time.RFC3339)
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "lease "):
			atual = map[string]any{"ip": strings.TrimSuffix(strings.Fields(l)[1], " {")}
		case atual == nil:
		case strings.HasPrefix(l, "starts "):
			atual["inicio"] = data(l, "starts ")
		case strings.HasPrefix(l, "ends "):
			atual["fim"] = data(l, "ends ")
		case strings.HasPrefix(l, "hardware ethernet "):
			atual["mac"] = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(l, "hardware ethernet "), ";"))
		case strings.HasPrefix(l, "client-hostname "):
			atual["nome"] = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(l, "client-hostname "), ";"), `"`)
		case strings.HasPrefix(l, "binding state "):
			atual["estado"] = strings.TrimSuffix(strings.TrimPrefix(l, "binding state "), ";")
		case l == "}":
			if (c.Campo == "ip" && atual["ip"] == c.Termo) || (c.Campo == "mac" && atual["mac"] == c.Termo) {
				r = append(r, atual)
			}
			atual = nil
		}
	}
	if len(r) > c.Limite {
		r = r[len(r)-c.Limite:]
	}
	return r, nil
}

// ExecutarConsulta roda os tipos pedidos (cada um com o seu erro, sem derrubar os outros)
func ExecutarConsulta(ctx context.Context, c Consulta) (map[string]any, error) {
	if !ModoFirewall() {
		return nil, fmt.Errorf("consulta só existe no conector de firewall")
	}
	if err := c.Validar(); err != nil {
		return nil, err
	}
	desde, _ := time.Parse(time.RFC3339, c.Desde)
	ate, _ := time.Parse(time.RFC3339, c.Ate)
	r := map[string]any{}
	erros := map[string]string{}
	for _, t := range c.Tipos {
		var v any
		var err error
		switch t {
		case "proxy":
			v, err = consultaProxy(ctx, c, desde, ate)
		case "ids":
			v, err = consultaIDS(c, desde, ate)
		case "conexoes":
			v, err = consultaConexoes(ctx, c)
		case "dhcp":
			v, err = consultaDHCP(c)
		}
		if err != nil {
			erros[t] = limitar(err.Error(), 300)
			continue
		}
		r[t] = v
	}
	r["erros"] = erros
	return r, nil
}
