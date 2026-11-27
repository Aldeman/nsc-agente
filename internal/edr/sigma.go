// Pacote edr: detecção de comportamento na própria estação. Lê os eventos do Sysmon (e alguns do
// Security/System), avalia regras no formato Sigma e manda ao Central só o que casou.
package edr

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Fonte: de onde vêm os eventos que a regra avalia
type Fonte struct {
	Canal string
	IDs   []int // vazio = a regra filtra por EventID na própria detecção
}

const CanalSysmon = "Microsoft-Windows-Sysmon/Operational"

// categorias Sigma → evento do Sysmon
var categorias = map[string][]int{
	"process_creation":     {1},
	"network_connection":   {3},
	"create_remote_thread": {8},
	"process_access":       {10},
	"file_event":           {11},
	"registry_add":         {12},
	"registry_delete":      {12},
	"registry_set":         {13},
	"registry_rename":      {14},
	"registry_event":       {12, 13, 14},
	"dns_query":            {22},
	"process_tampering":    {25},
}

var servicos = map[string]string{
	"security":   "Security",
	"system":     "System",
	"powershell": "Microsoft-Windows-PowerShell/Operational",
}

var niveis = map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}

type Regra struct {
	ID        string
	Titulo    string
	Descricao string
	Nivel     string
	Tags      []string
	Fonte     Fonte
	casa      func(Evento) bool
}

// Evento: campos do EventData (e "EventID"), comparados sem diferenciar maiúsculas
type Evento map[string]string

func (r *Regra) Casa(e Evento) bool { return r.casa(e) }

type regraYAML struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	Logsource   map[string]any `yaml:"logsource"`
	Detection   map[string]any `yaml:"detection"`
}

// Compilar lê uma regra Sigma (subconjunto: seleções por campo com contains/startswith/endswith/
// all/re/cidr/windash, curingas * e ?, null, listas, e condição com and/or/not/parênteses/
// "1 of x*"/"all of x*"/"them")
func Compilar(fonte []byte) (*Regra, error) {
	var y regraYAML
	if err := yaml.Unmarshal(fonte, &y); err != nil {
		return nil, err
	}
	if y.ID == "" || y.Title == "" {
		return nil, fmt.Errorf("regra sem id ou título")
	}
	if !niveis[y.Level] {
		return nil, fmt.Errorf("%s: nível %q inválido", y.ID, y.Level)
	}
	r := &Regra{ID: y.ID, Titulo: y.Title, Descricao: strings.TrimSpace(y.Description), Nivel: y.Level, Tags: y.Tags}
	if p, _ := y.Logsource["product"].(string); p != "windows" {
		return nil, fmt.Errorf("%s: só product windows", y.ID)
	}
	if cat, ok := y.Logsource["category"].(string); ok {
		ids, ok := categorias[cat]
		if !ok {
			return nil, fmt.Errorf("%s: categoria %q não suportada", y.ID, cat)
		}
		r.Fonte = Fonte{Canal: CanalSysmon, IDs: ids}
	} else if svc, ok := y.Logsource["service"].(string); ok {
		canal, ok := servicos[svc]
		if !ok {
			return nil, fmt.Errorf("%s: serviço %q não suportado", y.ID, svc)
		}
		r.Fonte = Fonte{Canal: canal}
	} else {
		return nil, fmt.Errorf("%s: logsource sem category/service", y.ID)
	}

	cond, _ := y.Detection["condition"].(string)
	if cond == "" {
		return nil, fmt.Errorf("%s: sem condition", y.ID)
	}
	sels := map[string]func(Evento) bool{}
	for nome, v := range y.Detection {
		if nome == "condition" || nome == "timeframe" {
			continue
		}
		f, err := compilarSelecao(v)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", y.ID, nome, err)
		}
		sels[nome] = f
	}
	casa, err := compilarCondicao(cond, sels)
	if err != nil {
		return nil, fmt.Errorf("%s: condition: %w", y.ID, err)
	}
	r.casa = casa
	return r, nil
}

// seleção: mapa (todos os campos) ou lista de mapas (qualquer um)
func compilarSelecao(v any) (func(Evento) bool, error) {
	switch x := v.(type) {
	case map[string]any:
		return compilarMapa(x)
	case []any:
		var alts []func(Evento) bool
		for _, it := range x {
			m, ok := it.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("lista de palavras-chave (sem campo) não é suportada")
			}
			f, err := compilarMapa(m)
			if err != nil {
				return nil, err
			}
			alts = append(alts, f)
		}
		return func(e Evento) bool {
			for _, f := range alts {
				if f(e) {
					return true
				}
			}
			return false
		}, nil
	}
	return nil, fmt.Errorf("seleção em formato não suportado")
}

func compilarMapa(m map[string]any) (func(Evento) bool, error) {
	var campos []func(Evento) bool
	for chave, v := range m {
		f, err := compilarCampo(chave, v)
		if err != nil {
			return nil, err
		}
		campos = append(campos, f)
	}
	return func(e Evento) bool {
		for _, f := range campos {
			if !f(e) {
				return false
			}
		}
		return true
	}, nil
}

func textoDe(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int:
		return strconv.Itoa(x), true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	}
	return "", false
}

func compilarCampo(chave string, v any) (func(Evento) bool, error) {
	partes := strings.Split(chave, "|")
	campo := partes[0]
	var modo string
	todos, windash := false, false
	for _, m := range partes[1:] {
		switch m {
		case "contains", "startswith", "endswith", "re", "cidr":
			if modo != "" {
				return nil, fmt.Errorf("%s: dois modificadores de comparação", chave)
			}
			modo = m
		case "all":
			todos = true
		case "windash":
			windash = true
		default:
			return nil, fmt.Errorf("%s: modificador %q não suportado", chave, m)
		}
	}
	var brutos []any
	if l, ok := v.([]any); ok {
		brutos = l
	} else {
		brutos = []any{v}
	}
	var testes []func(string, bool) bool // (valor do campo, existe)
	for _, b := range brutos {
		if b == nil {
			testes = append(testes, func(_ string, existe bool) bool { return !existe })
			continue
		}
		s, ok := textoDe(b)
		if !ok {
			return nil, fmt.Errorf("%s: valor em formato não suportado", chave)
		}
		variantes := []string{s}
		if windash && strings.HasPrefix(s, "-") {
			variantes = append(variantes, "/"+s[1:], "–"+s[1:], "—"+s[1:])
		} else if windash {
			variantes = append(variantes, strings.ReplaceAll(s, " -", " /"))
		}
		for _, s := range variantes {
			t, err := teste(modo, s)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", chave, err)
			}
			testes = append(testes, t)
		}
	}
	return func(e Evento) bool {
		val, existe := e[campo]
		if todos {
			for _, t := range testes {
				if !t(val, existe) {
					return false
				}
			}
			return len(testes) > 0
		}
		for _, t := range testes {
			if t(val, existe) {
				return true
			}
		}
		return false
	}, nil
}

func teste(modo, s string) (func(string, bool) bool, error) {
	baixo := strings.ToLower(s)
	switch modo {
	case "contains":
		return func(v string, ok bool) bool { return ok && strings.Contains(strings.ToLower(v), baixo) }, nil
	case "startswith":
		return func(v string, ok bool) bool { return ok && strings.HasPrefix(strings.ToLower(v), baixo) }, nil
	case "endswith":
		return func(v string, ok bool) bool { return ok && strings.HasSuffix(strings.ToLower(v), baixo) }, nil
	case "re":
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, err
		}
		return func(v string, ok bool) bool { return ok && re.MatchString(v) }, nil
	case "cidr":
		_, rede, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		return func(v string, ok bool) bool { ip := net.ParseIP(v); return ok && ip != nil && rede.Contains(ip) }, nil
	}
	if strings.ContainsAny(s, "*?") {
		re := regexp.MustCompile("(?is)^" + strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(s)) + "$")
		return func(v string, ok bool) bool { return ok && re.MatchString(v) }, nil
	}
	return func(v string, ok bool) bool { return ok && strings.EqualFold(v, s) }, nil
}

// ── condição ──

type analisador struct {
	toks []string
	pos  int
	sels map[string]func(Evento) bool
}

var reToken = regexp.MustCompile(`\(|\)|[^\s()]+`)

func compilarCondicao(c string, sels map[string]func(Evento) bool) (func(Evento) bool, error) {
	a := &analisador{toks: reToken.FindAllString(c, -1), sels: sels}
	f, err := a.ou()
	if err != nil {
		return nil, err
	}
	if a.pos != len(a.toks) {
		return nil, fmt.Errorf("sobrou %q", strings.Join(a.toks[a.pos:], " "))
	}
	return f, nil
}

func (a *analisador) prox() string {
	if a.pos < len(a.toks) {
		return strings.ToLower(a.toks[a.pos])
	}
	return ""
}

func (a *analisador) ou() (func(Evento) bool, error) {
	f, err := a.e()
	if err != nil {
		return nil, err
	}
	for a.prox() == "or" {
		a.pos++
		g, err := a.e()
		if err != nil {
			return nil, err
		}
		f1 := f
		f = func(e Evento) bool { return f1(e) || g(e) }
	}
	return f, nil
}

func (a *analisador) e() (func(Evento) bool, error) {
	f, err := a.nao()
	if err != nil {
		return nil, err
	}
	for a.prox() == "and" {
		a.pos++
		g, err := a.nao()
		if err != nil {
			return nil, err
		}
		f1 := f
		f = func(e Evento) bool { return f1(e) && g(e) }
	}
	return f, nil
}

func (a *analisador) nao() (func(Evento) bool, error) {
	if a.prox() == "not" {
		a.pos++
		f, err := a.nao()
		if err != nil {
			return nil, err
		}
		return func(e Evento) bool { return !f(e) }, nil
	}
	return a.atomo()
}

func (a *analisador) atomo() (func(Evento) bool, error) {
	t := a.prox()
	switch {
	case t == "":
		return nil, fmt.Errorf("condição incompleta")
	case t == "(":
		a.pos++
		f, err := a.ou()
		if err != nil {
			return nil, err
		}
		if a.prox() != ")" {
			return nil, fmt.Errorf("parêntese sem fechar")
		}
		a.pos++
		return f, nil
	case t == "1" || t == "all" || t == "any":
		a.pos++
		if a.prox() != "of" {
			return nil, fmt.Errorf("esperava 'of' depois de %q", t)
		}
		a.pos++
		padrao := a.toks[a.pos]
		a.pos++
		var alvo []func(Evento) bool
		for nome, f := range a.sels {
			if padrao == "them" || nomeCasa(padrao, nome) {
				alvo = append(alvo, f)
			}
		}
		if len(alvo) == 0 {
			return nil, fmt.Errorf("nenhuma seleção casa com %q", padrao)
		}
		if t == "all" {
			return func(e Evento) bool {
				for _, f := range alvo {
					if !f(e) {
						return false
					}
				}
				return true
			}, nil
		}
		return func(e Evento) bool {
			for _, f := range alvo {
				if f(e) {
					return true
				}
			}
			return false
		}, nil
	}
	f, ok := a.sels[a.toks[a.pos]]
	if !ok {
		return nil, fmt.Errorf("seleção %q não existe", a.toks[a.pos])
	}
	a.pos++
	return f, nil
}

func nomeCasa(padrao, nome string) bool {
	if strings.HasSuffix(padrao, "*") {
		return strings.HasPrefix(nome, strings.TrimSuffix(padrao, "*"))
	}
	return padrao == nome
}
