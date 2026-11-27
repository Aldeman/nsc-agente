package instalador

import (
	"os"
	"strings"
	"testing"
)

func ler(t *testing.T, n string) []byte {
	b, err := os.ReadFile("testdata/" + n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// manifestos reais do repositório do winget (baixados em 26/11/2026)
func TestEscolherManifestosReais(t *testing.T) {
	casos := []struct{ arq, id, tipo string }{
		{"7zip.7zip.installer.yaml", "7zip.7zip", ""},
		{"Google.Chrome.installer.yaml", "Google.Chrome", "wix"},
		{"Notepad++.Notepad++.installer.yaml", "Notepad++.Notepad++", ""},
		{"Mozilla.Firefox.installer.yaml", "Mozilla.Firefox", ""},
	}
	for _, c := range casos {
		e, err := Escolher(ler(t, c.arq), c.id)
		if err != nil {
			t.Fatalf("%s: %v", c.arq, err)
		}
		if !strings.HasPrefix(e.URL, "https://") || len(e.SHA256) != 64 || len(e.Args) == 0 {
			t.Fatalf("%s: escolha incompleta %+v", c.arq, e)
		}
		if c.tipo != "" && e.Tipo != c.tipo {
			t.Errorf("%s: tipo %s, esperado %s", c.arq, e.Tipo, c.tipo)
		}
		if strings.Contains(strings.ToLower(e.URL), "arm64") || strings.Contains(e.URL, "x86.") {
			t.Errorf("%s: escolheu instalador de outra arquitetura: %s", c.arq, e.URL)
		}
		t.Logf("%s → %s %v %s", c.id, e.Tipo, e.Args, e.URL)
	}
	if _, err := Escolher(ler(t, "Google.Chrome.installer.yaml"), "7zip.7zip"); err == nil {
		t.Error("aceitou manifesto de outro pacote")
	}
}

func TestRegrasDeEscolha(t *testing.T) {
	m := `PackageIdentifier: X.Y
PackageVersion: "1.0"
Installers:
- Architecture: x64
  InstallerType: exe
  InstallerUrl: https://x/a.exe
  InstallerSha256: ` + strings.Repeat("A", 64) + `
- Architecture: x64
  InstallerType: msix
  InstallerUrl: https://x/b.msix
  InstallerSha256: ` + strings.Repeat("B", 64) + `
- Architecture: x64
  Scope: user
  InstallerType: msi
  InstallerUrl: https://x/c.msi
  InstallerSha256: ` + strings.Repeat("C", 64) + `
- Architecture: x64
  InstallerType: nullsoft
  InstallerUrl: http://x/d.exe
  InstallerSha256: ` + strings.Repeat("D", 64) + `
`
	if _, err := Escolher([]byte(m), "X.Y"); err == nil {
		t.Fatal("deveria recusar: exe sem silencioso, msix, só usuário e http sem s")
	}
	m2 := strings.Replace(m, "InstallerType: exe\n", "InstallerType: exe\n  InstallerSwitches:\n    Silent: /quiet-x\n", 1)
	e, err := Escolher([]byte(m2), "X.Y")
	if err != nil || e.URL != "https://x/a.exe" || strings.Join(e.Args, " ") != "/quiet-x" {
		t.Fatalf("exe com silencioso declarado: %+v %v", e, err)
	}
}
