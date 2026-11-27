package coleta

import "testing"

func TestExecutavelDe(t *testing.T) {
	for img, esperado := range map[string]string{
		`"C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --service`: `C:\Program Files (x86)\AnyDesk\AnyDesk.exe`,
		`C:\Windows\system32\svchost.exe -k netsvcs`:             `C:\Windows\system32\svchost.exe`,
		`\SystemRoot\System32\drivers\x.sys`:                     `\SystemRoot\System32\drivers\x.sys`,
	} {
		if r := executavelDe(img); r != esperado {
			t.Errorf("%q → %q, esperado %q", img, r, esperado)
		}
	}
	if ehRemoto(`C:\Users\usuario\Downloads\AnyDesk (1).exe`) != "AnyDesk" || ehRemoto(`C:\Windows\explorer.exe`) != "" {
		t.Error("reconhecimento de acesso remoto errado")
	}
}
