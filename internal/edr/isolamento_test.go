package edr

import "testing"

func TestComplemento(t *testing.T) {
	s, err := complementoIPv4([]string{"203.0.113.10", "10.0.0.1", "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	if s != "0.0.0.0-10.0.0.0,10.0.0.2-203.0.113.9,203.0.113.11-255.255.255.255" {
		t.Error(s)
	}
	if s, _ := complementoIPv4([]string{"0.0.0.0", "255.255.255.255"}); s != "0.0.0.1-255.255.255.254" {
		t.Error(s)
	}
	if _, err := complementoIPv4([]string{"::1"}); err == nil {
		t.Error("IPv6 deveria falhar")
	}
	if !Protegido(`C:\Windows\System32\lsass.exe`) || !Protegido(`C:\ProgramData\NSControl\nsc-agente.exe`) || Protegido(`C:\Users\a\x.exe`) {
		t.Error("lista de protegidos")
	}
}
