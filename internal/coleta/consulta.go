package coleta

import (
	"fmt"
	"net"
	"regexp"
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
