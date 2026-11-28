package coleta

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
)

// PlanoFirewall: o que o conector de firewall lê na própria máquina e onde. Vem do Central, assinado,
// dentro do conteúdo (pacote conteudo): o agente não traz no código as rotas da API local, o endereço
// do Loki nem as consultas. O agente só faz leituras locais (GET em 127.0.0.1) e confere o plano aqui.
type PlanoFirewall struct {
	API struct {
		Base  string   `json:"base"`  // ex.: https://127.0.0.1:PORTA/api/
		Rotas []string `json:"rotas"` // relativas à base
		// Campos: por rota, o que mandar ao Central (true = tudo; objeto = só estas chaves; listas
		// aplicam a máscara a cada item). Rota sem máscara vai inteira.
		Campos map[string]any `json:"campos"`
		// Escrita: as ÚNICAS rotas em que o agente grava (isolar/liberar estação e identidades),
		// com método e corpo fixos no código (comandos firewall.isolar/liberar/identidades)
		Escrita struct {
			Isolamentos string `json:"isolamentos"`
			Identidades string `json:"identidades"`
		} `json:"escrita"`
	} `json:"api"`
	Loki struct {
		Base      string `json:"base"` // ex.: http://127.0.0.1:PORTA/loki/api/v1/
		Relatorio struct {
			PorSite      string `json:"porSite"`
			PorUsuario   string `json:"porUsuario"`
			BytesSite    string `json:"bytesSite"`
			BytesUsuario string `json:"bytesUsuario"`
		} `json:"relatorio"`
		// Agora: quem e o que mais trafegou nos últimos minutos (cards "Top usuário/site" da tela Rede);
		// opcional — plano sem estas consultas não manda o "agora"
		Agora struct {
			PorUsuario string `json:"porUsuario"`
			PorSite    string `json:"porSite"`
		} `json:"agora"`
		// Seletores: por campo da consulta (ip, usuario, dominio); {termo} = termo validado,
		// {termo_re} = termo como expressão regular literal dentro de "..."
		Seletores map[string]string `json:"seletores"`
		// Consulta: modelos com {sel}, {janela} e {por}
		Consulta struct {
			PorSite string            `json:"porSite"`
			Bytes   string            `json:"bytes"`
			Quem    string            `json:"quem"`
			QuemPor map[string]string `json:"quemPor"` // campo → agrupamento ({por})
		} `json:"consulta"`
		// Colunas: posição de cada campo na linha do log do proxy (separada por tabulação)
		Colunas struct {
			Usuario int `json:"usuario"`
			IP      int `json:"ip"`
			URL     int `json:"url"`
		} `json:"colunas"`
	} `json:"loki"`
	Categorias string `json:"categorias"` // pasta com <categoria>/domains (listas de categorias do proxy)
}

var (
	reBaseLocal = regexp.MustCompile(`^https?://127\.0\.0\.1:[0-9]{1,5}/[A-Za-z0-9/_-]*/$`)
	reRota      = regexp.MustCompile(`^[a-z0-9][a-z0-9/_-]{0,100}$`)
	reAgrupar   = regexp.MustCompile(`^[a-z_]+(, ?[a-z_]+){0,3}$`)
)

// Validar: só endereços locais, rotas simples e pasta absoluta sem "..": um plano assinado mas
// estranho não vira leitura fora da máquina nem de arquivo arbitrário.
func (p *PlanoFirewall) Validar() error {
	if !reBaseLocal.MatchString(p.API.Base) || !reBaseLocal.MatchString(p.Loki.Base) {
		return fmt.Errorf("plano do firewall: endereço que não é local")
	}
	if len(p.API.Rotas) == 0 || len(p.API.Rotas) > 50 {
		return fmt.Errorf("plano do firewall: quantidade de rotas inválida")
	}
	for _, r := range p.API.Rotas {
		if !reRota.MatchString(r) || strings.Contains(r, "//") {
			return fmt.Errorf("plano do firewall: rota inválida %q", r)
		}
	}
	for _, r := range []string{p.API.Escrita.Isolamentos, p.API.Escrita.Identidades} {
		if r != "" && (!reRota.MatchString(r) || strings.Contains(r, "//")) {
			return fmt.Errorf("plano do firewall: rota de escrita inválida %q", r)
		}
	}
	consultas := []string{p.Loki.Relatorio.PorSite, p.Loki.Relatorio.PorUsuario, p.Loki.Relatorio.BytesSite,
		p.Loki.Relatorio.BytesUsuario, p.Loki.Consulta.PorSite, p.Loki.Consulta.Bytes, p.Loki.Consulta.Quem}
	for _, s := range p.Loki.Seletores {
		consultas = append(consultas, s)
	}
	for _, q := range []string{p.Loki.Agora.PorUsuario, p.Loki.Agora.PorSite} {
		if len(q) > 2000 {
			return fmt.Errorf("plano do firewall: consulta do Loki grande demais")
		}
	}
	for _, q := range consultas {
		if q == "" || len(q) > 2000 {
			return fmt.Errorf("plano do firewall: consulta do Loki vazia ou grande demais")
		}
	}
	for _, g := range p.Loki.Consulta.QuemPor {
		if !reAgrupar.MatchString(g) {
			return fmt.Errorf("plano do firewall: agrupamento inválido %q", g)
		}
	}
	c := p.Loki.Colunas
	for _, n := range []int{c.Usuario, c.IP, c.URL} {
		if n < 0 || n > 50 {
			return fmt.Errorf("plano do firewall: coluna inválida")
		}
	}
	// caminho do firewall (Linux): validado com regras de caminho Unix também quando o agente roda no
	// Windows (filepath.IsAbs("/usr/...") é falso no Windows e o conteúdo inteiro era recusado)
	if p.Categorias != "" && (!strings.HasPrefix(p.Categorias, "/") || path.Clean(p.Categorias) != p.Categorias || strings.Contains(p.Categorias, "..")) {
		return fmt.Errorf("plano do firewall: pasta de categorias inválida")
	}
	return nil
}

var plano atomic.Pointer[PlanoFirewall]

// DefinirPlanoFirewall troca o plano em uso (nil = sem plano: o conector espera o Central)
func DefinirPlanoFirewall(p *PlanoFirewall) { plano.Store(p) }

func planoFirewall() (*PlanoFirewall, error) {
	p := plano.Load()
	if p == nil {
		return nil, fmt.Errorf("aguardando o plano de leitura do Central")
	}
	return p, nil
}

// mascarar devolve só o que a máscara pede (ver PlanoFirewall.API.Campos)
func mascarar(v any, m any) any {
	switch mm := m.(type) {
	case nil:
		return v
	case bool:
		if mm {
			return v
		}
		return nil
	case map[string]any:
		switch vv := v.(type) {
		case map[string]any:
			r := map[string]any{}
			for k, sub := range mm {
				if x, ok := vv[k]; ok && x != nil {
					r[k] = mascarar(x, sub)
				}
			}
			return r
		case []any:
			r := make([]any, 0, len(vv))
			for _, x := range vv {
				r = append(r, mascarar(x, mm))
			}
			return r
		}
		return nil
	}
	return nil
}
