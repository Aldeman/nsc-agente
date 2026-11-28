package edr

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
