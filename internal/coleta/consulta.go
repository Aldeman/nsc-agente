package coleta

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Consulta sob demanda num firewall (fase 2 do Central: busca e linha do tempo). O dado bruto fica na
// unidade; o Central pede um recorte (IP, MAC, domínio ou usuário, numa janela de tempo) e recebe só o
// resultado. Tipos e campos são uma lista fechada; o termo é validado pelo formato do campo.

type Consulta struct {
	Tipos  []string `json:"tipos"` // proxy | ids | conexoes | dhcp
	Campo  string   `json:"campo"` // ip | mac | dominio | usuario
	Termo  string   `json:"termo"`
	Desde  string   `json:"desde"`  // RFC3339
	Ate    string   `json:"ate"`    // RFC3339
	Limite int      `json:"limite"` // linhas por tipo (≤ 500)
}

var (
	TiposConsulta = map[string]bool{"proxy": true, "ids": true, "conexoes": true, "dhcp": true}
	reMac         = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	reDominio     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$`)
	reUsuario     = regexp.MustCompile(`^[\pL\pN._@\\ -]{1,64}$`)
)

// Validar confere tudo antes de qualquer leitura (o termo entra em consulta do Loki e em filtro)
func (c Consulta) Validar() error {
	if len(c.Tipos) == 0 || len(c.Tipos) > 4 {
		return fmt.Errorf("tipos inválidos")
	}
	for _, t := range c.Tipos {
		if !TiposConsulta[t] {
			return fmt.Errorf("tipo de consulta desconhecido: %q", t)
		}
	}
	switch c.Campo {
	case "ip":
		if ip := net.ParseIP(c.Termo); ip == nil || ip.To4() == nil {
			return fmt.Errorf("IP inválido")
		}
	case "mac":
		if !reMac.MatchString(c.Termo) {
			return fmt.Errorf("MAC inválido")
		}
	case "dominio":
		if len(c.Termo) > 253 || !reDominio.MatchString(c.Termo) {
			return fmt.Errorf("domínio inválido")
		}
	case "usuario":
		if !reUsuario.MatchString(c.Termo) {
			return fmt.Errorf("usuário inválido")
		}
	default:
		return fmt.Errorf("campo de consulta desconhecido")
	}
	d, err1 := time.Parse(time.RFC3339, c.Desde)
	a, err2 := time.Parse(time.RFC3339, c.Ate)
	if err1 != nil || err2 != nil || !a.After(d) || a.Sub(d) > 7*24*time.Hour {
		return fmt.Errorf("janela de tempo inválida (máx. 7 dias)")
	}
	if c.Limite < 1 || c.Limite > 500 {
		return fmt.Errorf("limite inválido")
	}
	return nil
}

// ConsultaEstacao: "qual programa desta estação falou com este domínio/IP?" (Busca do Central). A
// estação procura no próprio log do Sysmon (DNS e conexões) e devolve só o resumo por programa.
type ConsultaEstacao struct {
	Campo  string `json:"campo"` // dominio | ip
	Termo  string `json:"termo"`
	Desde  string `json:"desde"`
	Ate    string `json:"ate"`
	Limite int    `json:"limite"`
}

func (c ConsultaEstacao) Validar() error {
	switch c.Campo {
	case "ip":
		if ip := net.ParseIP(c.Termo); ip == nil || ip.To4() == nil {
			return fmt.Errorf("IP inválido")
		}
	case "dominio":
		if len(c.Termo) > 253 || !reDominio.MatchString(c.Termo) {
			return fmt.Errorf("domínio inválido")
		}
	default:
		return fmt.Errorf("campo de consulta desconhecido")
	}
	d, err1 := time.Parse(time.RFC3339, c.Desde)
	a, err2 := time.Parse(time.RFC3339, c.Ate)
	if err1 != nil || err2 != nil || !a.After(d) || a.Sub(d) > 7*24*time.Hour {
		return fmt.Errorf("janela de tempo inválida (máx. 7 dias)")
	}
	if c.Limite < 1 || c.Limite > 200 {
		return fmt.Errorf("limite inválido")
	}
	return nil
}

// casaDNS: o evento de DNS (QueryName, QueryResults) ou de conexão (DestinationHostname,
// DestinationIp) envolve o termo?
func (c ConsultaEstacao) casa(d map[string]string) (bool, string) {
	if c.Campo == "dominio" {
		for _, k := range []string{"QueryName", "DestinationHostname"} {
			v := strings.ToLower(strings.TrimSuffix(d[k], "."))
			if v != "" && (v == c.Termo || strings.HasSuffix(v, "."+c.Termo)) {
				return true, v
			}
		}
		return false, ""
	}
	if d["DestinationIp"] == c.Termo {
		return true, c.Termo + ":" + d["DestinationPort"]
	}
	for _, x := range strings.Split(d["QueryResults"], ";") {
		x = strings.TrimPrefix(strings.TrimSpace(x), "::ffff:")
		if x == c.Termo {
			return true, d["QueryName"]
		}
	}
	return false, ""
}

// ProgramaConsulta: uma linha do resultado
type ProgramaConsulta struct {
	Programa string `json:"programa"`
	Usuario  string `json:"usuario"`
	Vezes    int    `json:"vezes"`
	Primeiro string `json:"primeiro"`
	Ultimo   string `json:"ultimo"`
	Exemplo  string `json:"exemplo"`
	Via      string `json:"via"` // dns | conexao
}

// agregarConsulta junta os eventos por programa + usuário (mais vezes primeiro)
func agregarConsulta(c ConsultaEstacao, eventos []map[string]string) []ProgramaConsulta {
	por := map[string]*ProgramaConsulta{}
	for _, d := range eventos {
		ok, ex := c.casa(d)
		if !ok {
			continue
		}
		via := "dns"
		if d["EventID"] == "3" {
			via = "conexao"
		}
		k := strings.ToLower(d["Image"] + "|" + d["User"])
		p := por[k]
		if p == nil {
			p = &ProgramaConsulta{Programa: d["Image"], Usuario: d["User"], Primeiro: d["UtcTime"], Exemplo: ex, Via: via}
			por[k] = p
		}
		p.Vezes++
		if d["UtcTime"] > p.Ultimo {
			p.Ultimo = d["UtcTime"]
		}
		if d["UtcTime"] < p.Primeiro {
			p.Primeiro = d["UtcTime"]
		}
	}
	r := make([]ProgramaConsulta, 0, len(por))
	for _, p := range por {
		r = append(r, *p)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Vezes > r[j].Vezes })
	if len(r) > c.Limite {
		r = r[:c.Limite]
	}
	return r
}

// IPPrivado: só endereços da rede local (o isolamento e a identidade nunca valem para a internet)
func IPPrivado(s string) bool {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) || (ip[0] == 192 && ip[1] == 168)
}

// IdentidadeIP: quem está em cada IP (vai para os relatórios do proxy do firewall)
type IdentidadeIP struct {
	IP      string `json:"ip"`
	Usuario string `json:"usuario"`
	Estacao string `json:"estacao"`
}

var reTextoCurto = regexp.MustCompile(`^[^\x00-\x1f]{0,100}$`)

func ValidarIdentidades(l []IdentidadeIP) error {
	if len(l) > 5000 {
		return fmt.Errorf("identidades demais")
	}
	for _, x := range l {
		if !IPPrivado(x.IP) || x.Usuario == "" || !reTextoCurto.MatchString(x.Usuario) || !reTextoCurto.MatchString(x.Estacao) {
			return fmt.Errorf("identidade inválida")
		}
	}
	return nil
}
