//go:build linux

package coleta

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Resumo por HORA do firewall (navegação e IDS) para os gráficos e relatórios do Central. Na 1ª vez
// manda as últimas 24 h; depois, a hora em andamento (parcial) e as 3 anteriores, a cada 5 min — o Central
// grava por hora e substitui a hora que chega de novo, então a parcial vai sendo completada.

func coletoresRelatorio() []Coletor {
	if !ModoFirewall() {
		return nil
	}
	return []Coletor{{Tipo: "firewall_horas", Intervalo: 5 * time.Minute, Coletar: relatorioHoras, TempoMax: 4 * time.Minute}}
}

type itemHora struct {
	Nome      string  `json:"nome"`
	Acessos   float64 `json:"acessos"`
	Bloqueios float64 `json:"bloqueios"`
	Bytes     float64 `json:"bytes"`
}

func topItens(m map[string]*itemHora, n int) []itemHora {
	l := make([]itemHora, 0, len(m))
	for _, v := range m {
		l = append(l, *v)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Acessos+l[i].Bytes/1e6 > l[j].Acessos+l[j].Bytes/1e6 })
	if len(l) > n {
		l = l[:n]
	}
	return l
}

func lokiVetor(ctx context.Context, query string, fim time.Time) ([]map[string]any, error) {
	v, err := lokiGet(ctx, "query", url.Values{"query": {query}, "time": {strconv.FormatInt(fim.Unix(), 10)}})
	if err != nil {
		return nil, err
	}
	var r []map[string]any
	for _, x := range lista(mapa(v["data"])["result"]) {
		r = append(r, mapa(x))
	}
	return r, nil
}

func valor(m map[string]any) float64 {
	n, _ := strconv.ParseFloat(fmt.Sprint(lista(m["value"])[1]), 64)
	return n
}

// maxHosts: teto da lista completa de domínios da hora (conferida pelo Central com os indicadores de
// ameaça do módulo Threat Intelligence e descartada; o Central não guarda)
const maxHosts = 10000

func proxyHora(ctx context.Context, ini time.Time, comHosts bool) (map[string]any, error) {
	fim := ini.Add(time.Hour)
	p, err := planoFirewall()
	if err != nil {
		return nil, err
	}
	q := p.Loki.Relatorio // cópia: a janela da hora parcial muda só aqui
	// hora em andamento: o Loki não calcula com o fim no futuro (volta vazio) — consulta até agora, com a
	// janela desde o início da hora
	if agora := time.Now(); fim.After(agora) {
		janela := fmt.Sprintf("[%ds]", max(1, int(agora.Sub(ini).Seconds())))
		for _, c := range []*string{&q.PorSite, &q.PorUsuario, &q.BytesSite, &q.BytesUsuario} {
			*c = strings.ReplaceAll(*c, "[1h]", janela)
		}
		fim = agora
	}
	sites, usuarios, bloqueados := map[string]*itemHora{}, map[string]*itemHora{}, map[string]*itemHora{}
	pega := func(m map[string]*itemHora, k string) *itemHora {
		if m[k] == nil {
			m[k] = &itemHora{Nome: k}
		}
		return m[k]
	}
	var total, blq, bytes float64
	// por site e por usuário em consultas SEPARADAS: host×user multiplica as séries e estoura o limite
	// do Loki em cliente movimentado
	porSite, err := lokiVetor(ctx, q.PorSite, fim)
	if err != nil {
		return nil, err
	}
	for _, x := range porSite {
		met := mapa(x["metric"])
		n := valor(x)
		h := fmt.Sprint(met["host"])
		total += n
		pega(sites, h).Acessos += n
		if met["status"] == "403" {
			blq += n
			pega(sites, h).Bloqueios += n
			pega(bloqueados, h).Bloqueios += n
		}
	}
	nomeU := func(v any) string {
		u := fmt.Sprint(v)
		if u == "" || u == "<nil>" {
			return "(sem usuário)"
		}
		return u
	}
	if porUsuario, err := lokiVetor(ctx, q.PorUsuario, fim); err == nil {
		for _, x := range porUsuario {
			met := mapa(x["metric"])
			n := valor(x)
			u := pega(usuarios, nomeU(met["user"]))
			u.Acessos += n
			if met["status"] == "403" {
				u.Bloqueios += n
			}
		}
	}
	if tam, err := lokiVetor(ctx, q.BytesSite, fim); err == nil {
		for _, x := range tam {
			n := valor(x)
			bytes += n
			pega(sites, fmt.Sprint(mapa(x["metric"])["host"])).Bytes += n
		}
	}
	if tam, err := lokiVetor(ctx, q.BytesUsuario, fim); err == nil {
		for _, x := range tam {
			pega(usuarios, nomeU(mapa(x["metric"])["user"])).Bytes += valor(x)
		}
	}
	// os mais bloqueados (para o gráfico de bloqueios) separados dos mais acessados
	lb := make([]itemHora, 0, len(bloqueados))
	for _, v := range bloqueados {
		lb = append(lb, *v)
	}
	sort.Slice(lb, func(i, j int) bool { return lb[i].Bloqueios > lb[j].Bloqueios })
	if len(lb) > 30 {
		lb = lb[:30]
	}
	r := map[string]any{"total": total, "bloqueados": blq, "bytes": bytes, "sites": topItens(sites, 60), "usuarios": topItens(usuarios, 40),
		"sitesBloqueados": lb, "finalidades": finalidades(ctx, sites)}
	if comHosts {
		hosts := make([]string, 0, min(len(sites), maxHosts))
		for h := range sites {
			if len(hosts) >= maxHosts {
				break
			}
			if h != "" && h != "<nil>" {
				hosts = append(hosts, h)
			}
		}
		sort.Strings(hosts)
		r["hosts"] = hosts
	}
	return r, nil
}

// proxyAgora: top usuários e sites por volume na janela curta do plano (como os cards da Dashboard da v4)
func proxyAgora(ctx context.Context, p *PlanoFirewall) map[string]any {
	a := p.Loki.Agora
	if a.PorUsuario == "" || a.PorSite == "" {
		return nil
	}
	top := func(query, campo string) ([]itemHora, bool) {
		l, err := lokiVetor(ctx, query, time.Now())
		if err != nil {
			return nil, false
		}
		r := []itemHora{}
		for _, x := range l {
			nome, n := fmt.Sprint(mapa(x["metric"])[campo]), valor(x)
			if n > 0 && nome != "" && nome != "<nil>" {
				r = append(r, itemHora{Nome: nome, Bytes: n})
			}
		}
		sort.Slice(r, func(i, j int) bool { return r[i].Bytes > r[j].Bytes })
		if len(r) > 5 {
			r = r[:5]
		}
		return r, true
	}
	u, ok1 := top(a.PorUsuario, "user")
	s, ok2 := top(a.PorSite, "host")
	if !ok1 || !ok2 {
		return nil
	}
	return map[string]any{"usuarios": u, "sites": s}
}

// alertas do IDS na hora (eve.json de hoje ou de ontem, conforme a hora)
func idsHoras(horas []time.Time) map[int64]map[string]any {
	r := map[int64]map[string]any{}
	if len(horas) == 0 {
		return r
	}
	ini, fim := horas[0], horas[len(horas)-1].Add(time.Hour)
	type cont struct {
		Nome       string `json:"nome"`
		Categoria  string `json:"categoria,omitempty"`
		Severidade int    `json:"severidade,omitempty"`
		N          int    `json:"n"`
	}
	assin := map[int64]map[string]*cont{}
	orig := map[int64]map[string]*cont{}
	totais := map[int64]int{}
	bloq := map[int64]int{}
	for _, arq := range []string{"/var/log/suricata/eve.json.1", "/var/log/suricata/eve.json"} {
		f, err := os.Open(arq)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			l := sc.Bytes()
			if !strings.Contains(string(l), `"event_type":"alert"`) {
				continue
			}
			var e struct {
				Timestamp string `json:"timestamp"`
				Src       string `json:"src_ip"`
				Alert     struct {
					Action, Signature, Category string
					Severity                    int
				} `json:"alert"`
			}
			if json.Unmarshal(l, &e) != nil {
				continue
			}
			t, err := time.Parse("2006-01-02T15:04:05.999999-0700", e.Timestamp)
			if err != nil || t.Before(ini) || !t.Before(fim) {
				continue
			}
			h := t.Truncate(time.Hour).Unix()
			if assin[h] == nil {
				assin[h], orig[h] = map[string]*cont{}, map[string]*cont{}
			}
			totais[h]++
			if e.Alert.Action == "blocked" {
				bloq[h]++
			}
			if assin[h][e.Alert.Signature] == nil {
				assin[h][e.Alert.Signature] = &cont{Nome: e.Alert.Signature, Categoria: e.Alert.Category, Severidade: e.Alert.Severity}
			}
			assin[h][e.Alert.Signature].N++
			if orig[h][e.Src] == nil {
				orig[h][e.Src] = &cont{Nome: e.Src}
			}
			orig[h][e.Src].N++
		}
		f.Close()
	}
	top := func(m map[string]*cont, n int) []cont {
		l := make([]cont, 0, len(m))
		for _, v := range m {
			l = append(l, *v)
		}
		sort.Slice(l, func(i, j int) bool { return l[i].N > l[j].N })
		if len(l) > n {
			l = l[:n]
		}
		return l
	}
	for h, n := range totais {
		r[h] = map[string]any{"total": n, "bloqueados": bloq[h], "assinaturas": top(assin[h], 25), "origens": top(orig[h], 15)}
	}
	return r
}

func relatorioHoras(ctx context.Context) (any, error) {
	// v2: com as finalidades ("Para onde foi a internet") — reenvia as 24 h na atualização
	marca := filepath.Join(PastaAgente, "relatorio-iniciado-v3") // v3: regras novas de classificação (26/11)
	quantas := 3
	if _, err := os.Stat(marca); err != nil {
		quantas = 24 // primeira vez: um dia de histórico para os gráficos já nascerem com dados
	}
	quantas++                                // + a hora em andamento
	ultima := time.Now().Truncate(time.Hour) // hora em andamento (parcial)
	var horas []time.Time
	for i := quantas - 1; i >= 0; i-- {
		horas = append(horas, ultima.Add(-time.Duration(i)*time.Hour))
	}
	ids := idsHoras(horas)
	var r []map[string]any
	var erros []string
	// lista completa de domínios: só da última hora fechada e só nos primeiros minutos da hora nova
	// (2 envios por hora em vez de 12 — a lista é grande)
	fechada := ultima.Add(-time.Hour)
	recente := time.Since(ultima) < 12*time.Minute
	for _, h := range horas {
		item := map[string]any{"hora": h.UTC().Format(time.RFC3339)}
		if p, err := proxyHora(ctx, h, recente && h.Equal(fechada)); err == nil {
			item["proxy"] = p
		} else {
			erros = append(erros, limitar(err.Error(), 200))
		}
		if v, ok := ids[h.Unix()]; ok {
			item["ids"] = v
		} else {
			item["ids"] = map[string]any{"total": 0}
		}
		r = append(r, item)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if quantas == 24 {
		_ = os.WriteFile(marca, []byte(time.Now().Format(time.RFC3339)), 0o600)
	}
	return map[string]any{"horas": r, "erros": erros}, nil
}

type itemFinalidade struct {
	Nome    string   `json:"nome"`
	Grupo   string   `json:"grupo"`
	Acessos float64  `json:"acessos"`
	Bytes   float64  `json:"bytes"`
	Top     []string `json:"top"`
}

// finalidades: navegação LIBERADA da hora por finalidade (como o "Para onde foi a internet" da v4)
func finalidades(ctx context.Context, sites map[string]*itemHora) []itemFinalidade {
	porDom := map[string]*itemHora{}
	for h, v := range sites {
		d := DominioRegistravel(h)
		if porDom[d] == nil {
			porDom[d] = &itemHora{Nome: d}
		}
		porDom[d].Acessos += v.Acessos - v.Bloqueios
		porDom[d].Bytes += v.Bytes
	}
	doms := make([]string, 0, len(porDom))
	for d := range porDom {
		doms = append(doms, d)
	}
	cats := categoriasDe(ctx, doms)
	agg := map[string]*itemFinalidade{}
	type par struct {
		d string
		b float64
	}
	tops := map[string][]par{}
	for d, v := range porDom {
		if v.Acessos <= 0 && v.Bytes <= 0 {
			continue
		}
		f := Finalidade(d, cats[d])
		if agg[f] == nil {
			agg[f] = &itemFinalidade{Nome: f, Grupo: GrupoDaFinalidade[f]}
		}
		agg[f].Acessos += v.Acessos
		agg[f].Bytes += v.Bytes
		tops[f] = append(tops[f], par{d, v.Bytes + v.Acessos})
	}
	r := make([]itemFinalidade, 0, len(agg))
	for f, v := range agg {
		l := tops[f]
		sort.Slice(l, func(i, j int) bool { return l[i].b > l[j].b })
		for i := 0; i < len(l) && i < 5; i++ {
			v.Top = append(v.Top, l[i].d)
		}
		r = append(r, *v)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Bytes > r[j].Bytes })
	return r
}
