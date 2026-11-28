package edr

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Canais que o agente lê para o EDR (o índice entra no número do registro enviado ao Central, para
// eventos de canais diferentes não colidirem)
var Canais = []string{CanalSysmon, "Security", "System"}

// eventos de serviço que as regras usam (a consulta ao log já filtra por eles)
var idsServico = map[string][]int{"Security": {1102, 4625, 4720, 4732}, "System": {7045}}

var pesoNivel = map[string]int{"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// campos que vão ao Central junto com o alerta (o resto do evento fica na máquina)
var camposAlerta = []string{
	"Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "ProcessId", "ParentProcessId", "Hashes",
	"OriginalFileName", "IntegrityLevel", "CurrentDirectory", "SourceImage", "TargetImage", "GrantedAccess", "SourceProcessId",
	"TargetFilename", "TargetObject", "Details", "EventType", "DestinationIp", "DestinationPort", "DestinationHostname",
	"Protocol", "QueryName", "Type", "TargetUserName", "TargetSid", "TargetDomainName", "MemberName", "MemberSid",
	"SubjectUserName", "SubjectDomainName", "ServiceName", "ImagePath", "AccountName", "StartType",
}

type Motor struct {
	porCanal map[string][]*Regra
	mu       sync.Mutex
	ultimo   map[string]time.Time // regra+programa → último alerta enviado
	Silencio time.Duration
	excecoes map[string]bool // "regra|programa em minúsculas" que o Central mandou não alertar
}

// DefinirExcecoes troca a lista de "não alertar de novo" (regra + caminho exato do programa)
func (m *Motor) DefinirExcecoes(itens [][2]string) {
	x := map[string]bool{}
	for _, i := range itens {
		x[i[0]+"|"+strings.ToLower(i[1])] = true
	}
	m.mu.Lock()
	m.excecoes = x
	m.mu.Unlock()
}

func (m *Motor) excetuado(regra string, dados map[string]string) bool {
	prog := dados["Image"]
	if prog == "" {
		prog = dados["SourceImage"]
	}
	if prog == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.excecoes[regra+"|"+strings.ToLower(prog)]
}

func NovoMotor(regras []*Regra) *Motor {
	m := &Motor{porCanal: map[string][]*Regra{}, ultimo: map[string]time.Time{}, Silencio: 10 * time.Minute}
	for _, r := range regras {
		m.porCanal[r.Fonte.Canal] = append(m.porCanal[r.Fonte.Canal], r)
	}
	for _, rs := range m.porCanal { // a mais grave primeiro
		sort.SliceStable(rs, func(i, j int) bool { return pesoNivel[rs[i].Nivel] > pesoNivel[rs[j].Nivel] })
	}
	return m
}

// ConsultaIDs: o filtro de EventID da consulta ao log do canal ("EventID=1 or EventID=3…")
func (m *Motor) ConsultaIDs(canal string) string {
	ids := map[int]bool{}
	for _, r := range m.porCanal[canal] {
		for _, id := range r.Fonte.IDs {
			ids[id] = true
		}
	}
	for _, id := range idsServico[canal] {
		ids[id] = true
	}
	var l []string
	for id := range ids {
		l = append(l, fmt.Sprintf("EventID=%d", id))
	}
	sort.Strings(l)
	return strings.Join(l, " or ")
}

// Avaliar devolve os dados do alerta (nil = nada casou ou alerta repetido dentro do silêncio)
func (m *Motor) Avaliar(canal string, eventoID int, dados map[string]string, agora time.Time) map[string]string {
	ev := Evento(dados)
	for _, r := range m.porCanal[canal] {
		if len(r.Fonte.IDs) > 0 && !contem(r.Fonte.IDs, eventoID) {
			continue
		}
		if !r.Casa(ev) || m.excetuado(r.ID, dados) {
			continue
		}
		chave := r.ID + "|" + strings.ToLower(dados["Image"]+dados["SourceImage"]+dados["ServiceName"]+dados["TargetUserName"])
		m.mu.Lock()
		if t, ok := m.ultimo[chave]; ok && agora.Sub(t) < m.Silencio {
			m.mu.Unlock()
			return nil
		}
		m.ultimo[chave] = agora
		if len(m.ultimo) > 5000 {
			m.ultimo = map[string]time.Time{}
		}
		m.mu.Unlock()
		var tecnicas []string
		for _, t := range r.Tags {
			if strings.HasPrefix(t, "attack.t") {
				tecnicas = append(tecnicas, strings.ToUpper(strings.TrimPrefix(t, "attack.")))
			}
		}
		out := map[string]string{"regra": r.ID, "titulo": r.Titulo, "nivel": r.Nivel, "descricao": r.Descricao,
			"tecnicas": strings.Join(tecnicas, ","), "canal": canal}
		for _, c := range camposAlerta {
			if v, ok := dados[c]; ok && v != "" && v != "-" {
				out[c] = v
			}
		}
		return out
	}
	return nil
}

func contem(l []int, x int) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// Senhas erradas em sequência (4625): não é regra Sigma (precisa contar), fica aqui. 15 falhas em
// 10 min = alerta (força bruta ou senha vazada sendo testada); depois, silêncio de 30 min.
type ContadorFalhas struct {
	mu     sync.Mutex
	tempos []time.Time
	contas map[string]int
	origem map[string]int
	ultimo time.Time
}

func (c *ContadorFalhas) Registrar(dados map[string]string, agora time.Time) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.contas == nil {
		c.contas, c.origem = map[string]int{}, map[string]int{}
	}
	corte := agora.Add(-10 * time.Minute)
	i := 0
	for i < len(c.tempos) && c.tempos[i].Before(corte) {
		i++
	}
	c.tempos = append(c.tempos[i:], agora)
	if i > 0 && len(c.tempos) == 1 {
		c.contas, c.origem = map[string]int{}, map[string]int{}
	}
	if u := dados["TargetUserName"]; u != "" && len(c.contas) < 50 {
		c.contas[u]++
	}
	if ip := dados["IpAddress"]; ip != "" && ip != "-" && len(c.origem) < 50 {
		c.origem[ip]++
	}
	if len(c.tempos) < 15 || agora.Sub(c.ultimo) < 30*time.Minute {
		return nil
	}
	c.ultimo = agora
	lista := func(m map[string]int) string {
		var l []string
		for k, n := range m {
			l = append(l, fmt.Sprintf("%s (%d)", k, n))
		}
		sort.Strings(l)
		if len(l) > 8 {
			l = l[:8]
		}
		return strings.Join(l, ", ")
	}
	return map[string]string{"regra": "nsc-senhas-erradas", "nivel": "high", "canal": "Security", "tecnicas": "T1110",
		"titulo":    "Muitas senhas erradas em sequência",
		"descricao": fmt.Sprintf("%d tentativas de login com senha errada em 10 minutos: força bruta ou senha vazada sendo testada.", len(c.tempos)),
		"TargetUserName": lista(c.contas), "IpAddress": lista(c.origem)}
}
