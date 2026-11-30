package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDevidoHorarioERecuperacao(t *testing.T) {
	g := Novo(Ambiente{Pasta: t.TempDir(), SO: "linux"})
	loc := time.FixedZone("BRT", -3*3600)
	criado := time.Date(2026, 11, 30, 10, 0, 0, 0, loc)
	p := &Plano{Ligado: true, Pastas: []string{"/home"}, Horario: "22:00", Senha: "senha-bem-comprida-123"}
	if err := g.Definir("h1", p, criado); err != nil {
		t.Fatal(err)
	}
	// primeiro plano: não sai no meio do expediente
	if g.Devido(criado.Add(time.Hour)) {
		t.Fatal("não devia rodar antes do horário no primeiro dia")
	}
	if !g.Devido(time.Date(2026, 11, 30, 22, 1, 0, 0, loc)) {
		t.Fatal("devia rodar depois das 22h")
	}
	// máquina desligada às 22h: roda quando ligar de manhã
	if !g.Devido(time.Date(2026, 12, 1, 8, 0, 0, 0, loc)) {
		t.Fatal("devia recuperar o backup perdido")
	}
	g.registrar(Resultado{Sucesso: true}, time.Date(2026, 12, 1, 8, 30, 0, 0, loc))
	if g.Devido(time.Date(2026, 12, 1, 12, 0, 0, 0, loc)) {
		t.Fatal("já fez depois das 22h de ontem")
	}
	if !g.Devido(time.Date(2026, 12, 1, 22, 5, 0, 0, loc)) {
		t.Fatal("devia rodar às 22h de novo")
	}
	// falha: espera 1 h antes de tentar de novo
	falha := time.Date(2026, 12, 1, 22, 10, 0, 0, loc)
	g.registrar(Resultado{Erro: "rede"}, falha)
	if g.Devido(falha.Add(30*time.Minute)) || !g.Devido(falha.Add(61*time.Minute)) {
		t.Fatal("espera depois da falha errada")
	}
	// estado sobrevive ao reinício do agente
	g2 := Novo(Ambiente{Pasta: g.amb.Pasta, SO: "linux"})
	if g2.Hash() != "h1" || g2.Plano().Senha != p.Senha {
		t.Fatal("plano não foi guardado")
	}
	if st, _ := os.Stat(filepath.Join(g.amb.Pasta, "backup", "plano.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("plano.json com permissão %v", st.Mode().Perm())
	}
	// desligado não roda
	p2 := *p
	p2.Ligado = false
	_ = g.Definir("h2", &p2, falha)
	if g.Devido(falha.Add(48 * time.Hour)) {
		t.Fatal("desligado não roda")
	}
}

func TestPlanoInvalido(t *testing.T) {
	g := Novo(Ambiente{Pasta: t.TempDir(), SO: "linux"})
	if g.Definir("x", &Plano{Ligado: true, Pastas: []string{"/"}, Horario: "25:00", Senha: "senha-bem-comprida-123"}, time.Now()) == nil {
		t.Fatal("horário inválido aceito")
	}
	if g.Definir("x", &Plano{Ligado: true, Pastas: []string{"/"}, Horario: "22:00", Senha: "curta"}, time.Now()) == nil {
		t.Fatal("senha curta aceita")
	}
}

func TestExpandirUsuarios(t *testing.T) {
	raiz := t.TempDir()
	for _, d := range []string{"ana/Documents", "ana/Desktop", "ana/AppData", "Public/Documents", "Default/Documents", "joao/Pictures"} {
		_ = os.MkdirAll(filepath.Join(raiz, d), 0o755)
	}
	outra := t.TempDir()
	_ = os.MkdirAll(filepath.Join(raiz, "ana", "OneDrive - Empresa", "Documentos"), 0o755)
	_ = os.MkdirAll(filepath.Join(raiz, "joao", "My Drive"), 0o755)
	r := Expandir([]string{"@usuarios", outra, filepath.Join(raiz, "naoexiste")}, raiz, false)
	j := strings.Join(r, "|")
	for _, quer := range []string{"ana/Documents", "ana/Desktop", "joao/Pictures", outra} {
		if !strings.Contains(j, filepath.FromSlash(quer)) {
			t.Fatalf("faltou %s em %v", quer, r)
		}
	}
	if strings.Contains(j, "Public") || strings.Contains(j, "Default") || strings.Contains(j, "AppData") || strings.Contains(j, "naoexiste") || strings.Contains(j, "OneDrive") {
		t.Fatalf("pasta indevida em %v", r)
	}
	// com a opção de nuvem, entram as pastas sincronizadas
	j = strings.Join(Expandir([]string{"@usuarios"}, raiz, true), "|")
	if !strings.Contains(j, filepath.FromSlash("ana/OneDrive - Empresa")) || !strings.Contains(j, filepath.FromSlash("joao/My Drive")) {
		t.Fatalf("faltou a nuvem: %s", j)
	}
	if PadraoExato(`C:\Users\a\$Lixo [1].txt`) != `C:\Users\a\?Lixo [[]1].txt` {
		t.Fatal(PadraoExato(`C:\Users\a\$Lixo [1].txt`))
	}
}

func TestLerSaida(t *testing.T) {
	saida := `{"message_type":"status","percent_done":0.5}
{"message_type":"error","error":{"message":"open: Access is denied."},"during":"archival","item":"C:\\pagefile.sys"}
{"message_type":"summary","files_new":3,"files_changed":1,"data_added":5000,"data_added_packed":2100,"total_files_processed":40,"total_bytes_processed":90000,"snapshot_id":"abcdef0123456789"}
`
	r, erros := LerSaida(strings.NewReader(saida))
	if r == nil || r.Snapshot != "abcdef0123456789" || r.ArquivosNovos != 3 || r.DadosAdicionados != 2100 || r.TotalArquivos != 40 {
		t.Fatalf("resumo errado: %+v", r)
	}
	if len(erros) != 1 || !strings.Contains(erros[0], "Access is denied") {
		t.Fatalf("erros: %v", erros)
	}
}

func TestPastaRestauracaoNova(t *testing.T) {
	a := PastaRestauracao("linux", time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC))
	if a != "/var/restaurado-nscontrol/2026-12-01_093000" {
		t.Fatal(a)
	}
}
