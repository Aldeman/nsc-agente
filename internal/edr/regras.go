package edr

import (
	"fmt"
	"sort"
	"sync/atomic"
)

// As regras do EDR e a configuração do Sysmon NÃO ficam no código do agente: vêm do Central, assinadas,
// dentro do conteúdo (pacote conteudo). O agente traz só o motor que as avalia.

// CompilarRegras compila as regras recebidas (nome do arquivo → YAML Sigma)
func CompilarRegras(arquivos map[string][]byte) ([]*Regra, error) {
	nomes := make([]string, 0, len(arquivos))
	for n := range arquivos {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	var r []*Regra
	ids := map[string]bool{}
	for _, n := range nomes {
		x, err := Compilar(arquivos[n])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if ids[x.ID] {
			return nil, fmt.Errorf("id repetido: %s", x.ID)
		}
		ids[x.ID] = true
		r = append(r, x)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].ID < r[j].ID })
	return r, nil
}

var sysmonAtual atomic.Pointer[[]byte]

// DefinirConfigSysmon troca a configuração do Sysmon que o agente aplica (vazia = ainda não recebida)
func DefinirConfigSysmon(b []byte) {
	c := append([]byte(nil), b...)
	sysmonAtual.Store(&c)
}

func configSysmon() []byte {
	if p := sysmonAtual.Load(); p != nil {
		return *p
	}
	return nil
}
