package coleta

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestCalcularRecursos(t *testing.T) {
	t0 := time.Now()
	ant := &amostra{em: t0, ocupado: 100, total: 1000, procs: map[uint32]procAmostra{
		1: {nome: "chrome.exe", cpu: time.Second}, 2: {nome: "chrome.exe", cpu: 0}, 3: {nome: "antigo.exe", cpu: 5 * time.Second},
	}}
	atual := &amostra{em: t0.Add(10 * time.Second), ocupado: 600, total: 2000, memTotal: 8 << 30, memUsada: 6 << 30,
		discos: []VolumeUso{{Unidade: "C:", TotalBytes: 100, LivreBytes: 5}},
		procs: map[uint32]procAmostra{
			1: {nome: "chrome.exe", cpu: 6 * time.Second, memoria: 300}, 2: {nome: "chrome.exe", cpu: 2 * time.Second, memoria: 200},
			3: {nome: "outro.exe", cpu: 9 * time.Second, memoria: 900}, // PID reaproveitado: não conta CPU
			4: {nome: "novo.exe", cpu: time.Second, memoria: 10},
		}}
	r := calcularRecursos(ant, atual, 2)
	if r.CPU != 50 || r.IntervaloSeg != 10 || r.MemUsada != 6<<30 {
		t.Fatalf("cpu/intervalo/memória: %+v", r)
	}
	// chrome: (5 s + 2 s) / (10 s × 2 núcleos) = 35%
	if len(r.TopCPU) != 1 || r.TopCPU[0].Nome != "chrome.exe" || r.TopCPU[0].CPU != 35 || r.TopCPU[0].Quantidade != 2 {
		t.Fatalf("topCpu: %+v", r.TopCPU)
	}
	if len(r.TopMemoria) != 3 || r.TopMemoria[0].Nome != "outro.exe" || r.TopMemoria[1].MemoriaBytes != 500 {
		t.Fatalf("topMemoria: %+v", r.TopMemoria)
	}
}

func TestRecursosDeVerdade(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip()
	}
	recursosAnterior = nil
	v, err := recursos(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := v.(Recursos)
	if r.MemTotal == 0 || r.MemUsada == 0 || r.MemUsada > r.MemTotal || len(r.Discos) == 0 || r.CPU < 0 || r.CPU > 100 || len(r.TopMemoria) == 0 {
		t.Fatalf("leitura estranha: %+v", r)
	}
	t.Logf("cpu %.1f%% mem %d/%d MB discos %+v topMem %+v", r.CPU, r.MemUsada>>20, r.MemTotal>>20, r.Discos, r.TopMemoria[0])
}
