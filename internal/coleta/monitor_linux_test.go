//go:build linux

package coleta

import "testing"

func TestLerPing(t *testing.T) {
	ok := lerPing("--- 10.0.0.1 ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 405ms\nrtt min/avg/max/mdev = 0.412/0.538/0.701/0.120 ms\n")
	if ok.Enviados != 3 || ok.Recebidos != 3 || ok.Ms == nil || *ok.Ms != 0.538 {
		t.Fatalf("leitura errada: %+v", ok)
	}
	perdeu := lerPing("--- 10.0.0.9 ping statistics ---\n3 packets transmitted, 0 received, 100% packet loss, time 2043ms\n")
	if perdeu.Enviados != 3 || perdeu.Recebidos != 0 || perdeu.Ms != nil {
		t.Fatalf("perda total errada: %+v", perdeu)
	}
	parcial := lerPing("3 packets transmitted, 2 received, +1 errors, 33.3333% packet loss, time 402ms\nrtt min/avg/max/mdev = 1.1/2.5/3.9/1.4 ms")
	if parcial.Recebidos != 2 || *parcial.Ms != 2.5 {
		t.Fatalf("parcial errado: %+v", parcial)
	}
}

func TestEnderecoNaoViraOpcao(t *testing.T) {
	n := DefinirAlvosMonitor("h", []AlvoMonitor{{ID: "a", Endereco: "-c99", Ping: true}, {ID: "b", Endereco: "10.0.0.1", Ping: true, URL: "file:///etc/passwd"}})
	if n != 1 || alvosMonitor()[0].ID != "b" || alvosMonitor()[0].URL != "" {
		t.Fatalf("validação falhou: %+v", alvosMonitor())
	}
}
