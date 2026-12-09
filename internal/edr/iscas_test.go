package edr

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestIscas(t *testing.T) {
	perfil, dados := t.TempDir(), t.TempDir()
	for _, d := range []string{"Documents", "Desktop", filepath.Join("OneDrive", "Documents")} {
		_ = os.MkdirAll(filepath.Join(perfil, d), 0o755)
	}
	perfisFn = func() []string { return []string{perfil} }
	raizesFn = func() []string { return []string{dados} }
	defer func() { perfisFn, raizesFn = perfisUsuarios, raizesDados }()

	c := &ConfigIscas{Pastas: []string{"Documents", "Desktop", `OneDrive\Documents`, "OneDrive/Documents", "Pictures", "<raizes>"}, Nomes: []string{"000 Contas.xlsx", "zz Contratos.docx"}}
	if err := c.Validar(); err != nil {
		t.Fatal(err)
	}
	// já existe um arquivo do usuário com o nome da isca: não é tocado nem vigiado
	alheio := filepath.Join(perfil, "Desktop", "zz Contratos.docx")
	_ = os.WriteFile(alheio, []byte("do usuário"), 0o644)

	l, erros := PlantarIscas(c, nil)
	if len(erros) > 0 {
		t.Fatal(erros)
	}
	// Documents (2) + Desktop (1, o outro é do usuário) + raiz de dados (2); OneDrive e Pictures (inexistente) fora
	if len(l) != 5 {
		t.Fatalf("%d iscas: %v", len(l), l)
	}
	for _, i := range l {
		if filepath.Base(filepath.Dir(i.Caminho)) == "Documents" && filepath.Base(filepath.Dir(filepath.Dir(i.Caminho))) == "OneDrive" {
			t.Fatal("OneDrive não pode receber isca")
		}
	}
	if ConferirIscas(l, true) != nil {
		t.Fatal("intactas não podem alertar")
	}
	// replantar mantém as mesmas (mesmo hash)
	l2, _ := PlantarIscas(c, l)
	if len(l2) != 5 || l2[0].Hash != l[0].Hash {
		t.Fatal("replantio trocou isca intacta")
	}

	alterada, apagada, renomeada := l[0].Caminho, l[1].Caminho, l[2].Caminho
	_ = os.WriteFile(alterada, []byte("criptografado"), 0o644)
	_ = os.Remove(apagada)
	_ = os.Rename(renomeada, renomeada+".lockbit")
	ms := ConferirIscas(l, false)
	acoes := map[string]string{}
	for _, m := range ms {
		acoes[m.Isca.Caminho] = m.Acao
		if m.Acao == "renomeado" && m.Novo != filepath.Base(renomeada)+".lockbit" {
			t.Errorf("nome novo: %q", m.Novo)
		}
	}
	if len(ms) != 3 || acoes[alterada] != "alterado" || acoes[apagada] != "apagado" || acoes[renomeada] != "renomeado" {
		t.Fatalf("%v", acoes)
	}
	// mesmo tamanho e data, conteúdo trocado: só o hash completo pega
	i := l[3]
	b, _ := os.ReadFile(i.Caminho)
	b[0] ^= 0xff
	_ = os.WriteFile(i.Caminho, b, 0o644)
	_ = os.Chtimes(i.Caminho, time.Now(), i.Mod)
	if len(ConferirIscas([]Isca{i}, false)) != 0 || len(ConferirIscas([]Isca{i}, true)) != 1 {
		t.Error("hash completo deveria pegar a troca silenciosa")
	}
	a := AlertaIsca(ms[0])
	if a["nivel"] != "critical" || a["regra"] != "nsc-isca" || a["TargetFilename"] == "" {
		t.Errorf("%v", a)
	}

	// remover: só apaga as intactas (a alterada fica para a investigação)
	RemoverIscas(l)
	if _, err := os.Stat(l[4].Caminho); !os.IsNotExist(err) {
		t.Error("isca intacta deveria sumir")
	}
	if _, err := os.Stat(alterada); err != nil {
		t.Error("isca alterada não pode ser apagada")
	}
	if _, err := os.Stat(alheio); err != nil {
		t.Error("arquivo do usuário não pode ser apagado")
	}
}

func TestIscasValidar(t *testing.T) {
	ruins := []ConfigIscas{
		{Pastas: []string{`..\Windows`}, Nomes: []string{"a.txt"}},
		{Pastas: []string{`C:\Windows`}, Nomes: []string{"a.txt"}},
		{Pastas: []string{"Documents"}, Nomes: []string{`..\a.txt`}},
		{Pastas: []string{"Documents"}, Nomes: []string{"sem-extensao"}},
		{Pastas: []string{"Documents"}, Nomes: nil},
	}
	for i, c := range ruins {
		if c.Validar() == nil {
			t.Errorf("config ruim %d aceita", i)
		}
	}
}

func TestIscasModelos(t *testing.T) {
	perfil, dados := t.TempDir(), t.TempDir()
	for _, d := range []string{"Documents", "Downloads"} {
		_ = os.MkdirAll(filepath.Join(perfil, d), 0o755)
	}
	perfisFn = func() []string { return []string{perfil} }
	raizesFn = func() []string { return []string{dados} }
	defer func() { perfisFn, raizesFn = perfisUsuarios, raizesDados }()

	// formato antigo plantado antes (agente 0.22): some ao trocar para modelos
	antigo := &ConfigIscas{Pastas: []string{"Documents", "Downloads", "<raizes>"}, Nomes: []string{"!000 Exemplo antigo.xlsx"}}
	velhas, _ := PlantarIscas(antigo, nil)
	if len(velhas) != 3 {
		t.Fatalf("antigas: %d", len(velhas))
	}

	c := &ConfigIscas{Pastas: antigo.Pastas, Nomes: antigo.Nomes, PorPasta: 2,
		Modelos: []string{"{data}_{hora}_amostra.pdf", "Teste_{n6}.pdf", "planilha_{data}_{hhmm}.xlsx", "tabela_{n4}.xlsx", "texto_{n5}.docx"}}
	if err := c.Validar(); err != nil {
		t.Fatal(err)
	}
	l, erros := PlantarIscas(c, velhas)
	if len(erros) > 0 || len(l) != 6 {
		t.Fatalf("%d iscas, erros %v", len(l), erros)
	}
	for _, v := range velhas {
		if _, err := os.Stat(v.Caminho); !os.IsNotExist(err) {
			t.Errorf("isca antiga ficou: %s", v.Caminho)
		}
	}
	porDir := map[string][]string{}
	for _, i := range l {
		nome := filepath.Base(i.Caminho)
		porDir[filepath.Dir(i.Caminho)] = append(porDir[filepath.Dir(i.Caminho)], nome)
		st, _ := os.Stat(i.Caminho)
		if time.Since(st.ModTime()) < 48*time.Hour {
			t.Errorf("data do arquivo deveria ser antiga: %s", st.ModTime())
		}
		b, _ := os.ReadFile(i.Caminho)
		switch filepath.Ext(nome) {
		case ".pdf":
			if !strings.HasPrefix(string(b), "%PDF-1.4") || !strings.HasSuffix(string(b), "%%EOF\n") {
				t.Errorf("pdf inválido: %s", nome)
			}
		case ".xlsx", ".docx":
			z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatalf("%s: %v", nome, err)
			}
			achou := false
			for _, f := range z.File {
				achou = achou || f.Name == "xl/worksheets/sheet1.xml" || f.Name == "word/document.xml"
			}
			if !achou {
				t.Errorf("%s sem a parte principal", nome)
			}
		}
	}
	for d, nomes := range porDir {
		if len(nomes) != 2 || nomes[0] == nomes[1] {
			t.Errorf("%s: %v", d, nomes)
		}
		comNumero := false
		for _, n := range nomes {
			comNumero = comNumero || (n[0] >= '0' && n[0] <= '9')
		}
		if !comNumero {
			t.Errorf("%s: nenhuma isca começa com número (fica no fim da pasta): %v", d, nomes)
		}
	}
	// replantar mantém as mesmas
	l2, _ := PlantarIscas(c, l)
	if len(l2) != 6 || NomesIscas(l2)[0] != NomesIscas(l)[0] {
		t.Fatal("replantio trocou isca intacta")
	}
	// apagada: na próxima rodada nasce outra (nome novo) e a lista volta a 6
	_ = os.Remove(l[0].Caminho)
	var resto []Isca
	for _, i := range l[1:] {
		resto = append(resto, i)
	}
	l3, _ := PlantarIscas(c, resto)
	if len(l3) != 6 {
		t.Fatalf("depois de apagar: %d", len(l3))
	}

	// alerta manual: gravidade média (não isola a máquina)
	a := AlertaIscaManual(Mudanca{Isca: l[0], Acao: "apagado"}, "movido para a Lixeira", `EMPRESA\suporte09`, "")
	if a["nivel"] != "medium" || a["regra"] != "nsc-isca" || a["User"] != `EMPRESA\suporte09` || !strings.Contains(a["descricao"], "Lixeira") {
		t.Errorf("%v", a)
	}
}

func TestIscasModelosValidar(t *testing.T) {
	ruins := []ConfigIscas{
		{Pastas: []string{"Documents"}, Modelos: []string{`..\{data}.pdf`}},
		{Pastas: []string{"Documents"}, Modelos: []string{"{data}"}},
		{Pastas: []string{"Documents"}, Modelos: []string{"a;b_{n4}.pdf"}},
		{Pastas: []string{"Documents"}, Modelos: []string{"{n4}.pdf"}, PorPasta: 9},
	}
	for i, c := range ruins {
		if c.Validar() == nil {
			t.Errorf("config ruim %d aceita", i)
		}
	}
	re := regexModelo("planilha_{data}_{hhmm}.xlsx")
	if !re.MatchString("PLANILHA_20261104_0931.xlsx") || re.MatchString("planilha_2026_0931.xlsx") {
		t.Error("regexModelo")
	}
}

func TestSysmonComIscas(t *testing.T) {
	base := `<Sysmon schemaversion="4.50"><EventFiltering><RuleGroup name="x" groupRelation="or">` +
		`<FileDelete onmatch="include" /></RuleGroup><RuleGroup name="y" groupRelation="or"><FileCreate onmatch="include">` +
		`<TargetFilename condition="contains">x</TargetFilename></FileCreate></RuleGroup></EventFiltering></Sysmon>`
	DefinirConfigSysmon([]byte(base))
	DefinirNomesIscas(nil)
	if string(configSysmon()) != base {
		t.Fatal("sem iscas a configuração não muda")
	}
	DefinirNomesIscas([]string{"20261104_093112_amostra.pdf", "Teste_000231.pdf"})
	defer DefinirNomesIscas(nil)
	c := string(configSysmon())
	if !strings.Contains(c, `<TargetFilename condition="contains any">20261104_093112_amostra;Teste_000231</TargetFilename>`) ||
		!strings.Contains(c, "<FileDeleteDetected onmatch=\"include\">") || !strings.Contains(c, `schemaversion="4.90"`) {
		t.Fatal(c)
	}
	s := string(configSysmonSemExclusao())
	if strings.Contains(s, "FileDeleteDetected") || !strings.Contains(s, `schemaversion="4.50"`) || !strings.Contains(s, "20261104_093112_amostra;Teste_000231") {
		t.Fatal(s)
	}
}

func TestCaminhoOriginalLixeira(t *testing.T) {
	p := `C:\Users\Suporte-09\Downloads\20261104_093112.pdf`
	u := utf16.Encode([]rune(p + "\x00"))
	b := make([]byte, 28+2*len(u))
	binary.LittleEndian.PutUint64(b[0:], 2)
	binary.LittleEndian.PutUint32(b[24:], uint32(len(u)))
	for i, x := range u {
		binary.LittleEndian.PutUint16(b[28+2*i:], x)
	}
	if got := caminhoOriginalLixeira(b); got != p {
		t.Fatalf("%q", got)
	}
	if caminhoOriginalLixeira([]byte("lixo")) != "" {
		t.Fatal("arquivo curto")
	}
}
