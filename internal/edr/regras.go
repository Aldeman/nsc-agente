package edr

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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

var nomesIscasSysmon atomic.Pointer[[]string]

// DefinirNomesIscas: nomes das iscas DESTA máquina, que entram na configuração do Sysmon (o Central não
// conhece os nomes, sorteados aqui)
func DefinirNomesIscas(n []string) {
	c := append([]string(nil), n...)
	nomesIscasSysmon.Store(&c)
}

func configBase() []byte {
	if p := sysmonAtual.Load(); p != nil {
		return *p
	}
	return nil
}

// configSysmon: a do Central + as iscas desta máquina (criação da cópia criptografada e exclusão)
func configSysmon() []byte { return comIscas(configBase(), true) }

// configSysmonSemExclusao: plano B para Sysmon que não aceita a regra de exclusão (evento 26)
func configSysmonSemExclusao() []byte { return comIscas(configBase(), false) }

var reSchemaSysmon = regexp.MustCompile(`schemaversion="[0-9.]+"`)

func comIscas(xml []byte, exclusao bool) []byte {
	var nomes []string
	if p := nomesIscasSysmon.Load(); p != nil {
		nomes = *p
	}
	if len(xml) == 0 || len(nomes) == 0 {
		return xml
	}
	var ok []string
	for _, n := range nomes {
		if n != "" && !strings.ContainsAny(n, ";<>&\"") {
			ok = append(ok, n)
		}
	}
	if len(ok) == 0 {
		return xml
	}
	s := string(xml)
	const criar = `<FileCreate onmatch="include">`
	if strings.Contains(s, criar) {
		bases := make([]string, len(ok))
		for i, n := range ok {
			bases[i] = strings.TrimSuffix(n, filepath.Ext(n))
		}
		s = strings.Replace(s, criar, criar+"\n        <TargetFilename condition=\"contains any\">"+strings.Join(bases, ";")+"</TargetFilename>", 1)
	}
	const apagar = `<FileDelete onmatch="include" />`
	if exclusao && strings.Contains(s, apagar) {
		s = strings.Replace(s, apagar, apagar+"\n      <FileDeleteDetected onmatch=\"include\">\n        <TargetFilename condition=\"contains any\">"+
			strings.Join(ok, ";")+"</TargetFilename>\n      </FileDeleteDetected>", 1)
		s = reSchemaSysmon.ReplaceAllString(s, `schemaversion="4.90"`)
	}
	return []byte(s)
}
