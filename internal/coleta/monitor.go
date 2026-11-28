package coleta

import (
	"regexp"
	"strings"
	"sync/atomic"
)

// Monitoramento da rede: o Central manda (no check-in) a lista de equipamentos que ESTE firewall checa;
// o coletor "monitor" (monitor_linux.go) faz ping, portas TCP e HTTP a cada minuto. Só fatos — quem
// decide se caiu é o Central.

type AlvoMonitor struct {
	ID       string `json:"id"`
	Endereco string `json:"endereco"`
	Ping     bool   `json:"ping"`
	Portas   []int  `json:"portas"`
	URL      string `json:"url"`
}

type listaMonitor struct {
	hash  string
	alvos []AlvoMonitor
}

var monitorAtual atomic.Pointer[listaMonitor]

// IP ou nome; nunca começa com "-" (não vira opção do ping)
var reEnderecoMonitor = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`)

const maxAlvosMonitor = 2000

// DefinirAlvosMonitor troca a lista (descarta o que não passa na validação)
func DefinirAlvosMonitor(hash string, alvos []AlvoMonitor) int {
	ok := make([]AlvoMonitor, 0, len(alvos))
	for _, a := range alvos {
		if len(ok) >= maxAlvosMonitor || !reEnderecoMonitor.MatchString(a.Endereco) {
			continue
		}
		if a.URL != "" && !(strings.HasPrefix(a.URL, "http://") || strings.HasPrefix(a.URL, "https://")) {
			a.URL = ""
		}
		portas := a.Portas[:0:0]
		for _, p := range a.Portas {
			if p > 0 && p < 65536 && len(portas) < 10 {
				portas = append(portas, p)
			}
		}
		a.Portas = portas
		ok = append(ok, a)
	}
	monitorAtual.Store(&listaMonitor{hash: hash, alvos: ok})
	return len(ok)
}

// HashMonitor: o que o agente tem (vazio = nada ainda; o Central manda a lista)
func HashMonitor() string {
	if l := monitorAtual.Load(); l != nil {
		return l.hash
	}
	return ""
}

func alvosMonitor() []AlvoMonitor {
	if l := monitorAtual.Load(); l != nil {
		return l.alvos
	}
	return nil
}
