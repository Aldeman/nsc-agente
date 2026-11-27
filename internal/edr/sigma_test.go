package edr

import (
	"strings"
	"testing"
	"time"
)

func TestCondicao(t *testing.T) {
	r, err := Compilar([]byte(`
title: t
id: t1
level: low
logsource: {product: windows, category: process_creation}
detection:
  sel_a: {Image|endswith: '\a.exe'}
  sel_b: {CommandLine|contains: x}
  filtro: {User: null}
  condition: (1 of sel_* and not filtro) or all of sel_*
`))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Casa(Evento{"Image": `C:\a.exe`, "User": "u"}) {
		t.Error("1 of sel_* com User presente deveria casar")
	}
	if r.Casa(Evento{"Image": `C:\a.exe`}) {
		t.Error("filtro null (campo ausente) deveria excluir")
	}
	if !r.Casa(Evento{"Image": `C:\A.EXE`, "CommandLine": "X"}) {
		t.Error("all of sel_* e sem diferenciar maiúsculas")
	}
	for _, ruim := range []string{"sel_a and", "(sel_a", "nao_existe", "1 sel_a"} {
		if _, err := compilarCondicao(ruim, map[string]func(Evento) bool{"sel_a": func(Evento) bool { return true }}); err == nil {
			t.Errorf("condição %q deveria falhar", ruim)
		}
	}
}

// regras de exemplo só para o teste (as de verdade vêm do Central)
const regrasTeste = `
title: Apagar cópias de sombra
id: t-002
level: critical
tags: [attack.impact, attack.t1490]
logsource: {product: windows, category: process_creation}
detection:
  sel: {Image|endswith: '\vssadmin.exe', CommandLine|contains|all: ['delete', 'shadows']}
  condition: sel
`

const regraAdulteracao = `
title: Adulteração de processo
id: t-022
level: high
logsource: {product: windows, category: process_tampering}
detection:
  sel: {Type: 'Image is replaced'}
  condition: sel
`

func TestMotor(t *testing.T) {
	rs, err := CompilarRegras(map[string][]byte{"a.yml": []byte(regrasTeste), "b.yml": []byte(regraAdulteracao)})
	if err != nil {
		t.Fatal(err)
	}
	m := NovoMotor(rs)
	if q := m.ConsultaIDs("Security"); q != "EventID=1102 or EventID=4720 or EventID=4732" {
		t.Error(q)
	}
	if q := m.ConsultaIDs(CanalSysmon); !strings.Contains(q, "EventID=1 ") || !strings.Contains(q, "EventID=25") {
		t.Error(q)
	}
	agora := time.Now()
	ev := map[string]string{"Image": `C:\Windows\System32\vssadmin.exe`, "CommandLine": "vssadmin delete shadows /all", "User": `PC\ana`, "Lixo": "x"}
	a := m.Avaliar(CanalSysmon, 1, ev, agora)
	if a == nil || a["regra"] != "t-002" || a["nivel"] != "critical" || a["User"] != `PC\ana` || a["Lixo"] != "" || a["tecnicas"] != "T1490" {
		t.Fatalf("%v", a)
	}
	if m.Avaliar(CanalSysmon, 1, ev, agora.Add(time.Minute)) != nil {
		t.Error("repetido dentro do silêncio")
	}
	if m.Avaliar(CanalSysmon, 1, ev, agora.Add(11*time.Minute)) == nil {
		t.Error("depois do silêncio volta a alertar")
	}
	m.DefinirExcecoes([][2]string{{"t-002", `c:\windows\system32\VSSADMIN.exe`}})
	if m.Avaliar(CanalSysmon, 1, ev, agora.Add(2*time.Hour)) != nil {
		t.Error("exceção (regra + programa, sem diferenciar maiúsculas) deveria silenciar")
	}
	m.DefinirExcecoes(nil)
	if m.Avaliar(CanalSysmon, 1, ev, agora.Add(3*time.Hour)) == nil {
		t.Error("sem exceção volta a alertar")
	}
	if m.Avaliar(CanalSysmon, 3, ev, agora.Add(time.Hour)) != nil {
		t.Error("evento 3 não é process_creation")
	}
}
