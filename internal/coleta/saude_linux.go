//go:build linux

package coleta

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func coletoresSaude() []Coletor {
	return append(append(append([]Coletor{{Tipo: "saude", Intervalo: time.Hour, Coletar: saude}}, coletoresFirewall()...), coletoresRelatorio()...), coletoresMonitor()...)
}

func saude(ctx context.Context) (any, error) {
	s := Saude{Discos: []SaudeDisco{}, Volumes: []Disco{}, Baterias: []SaudeBateria{}}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		s.Volumes = append(s.Volumes, Disco{Unidade: "/", TotalBytes: st.Blocks * uint64(st.Bsize), LivreBytes: st.Bavail * uint64(st.Bsize)})
	}
	bats, _ := filepath.Glob("/sys/class/power_supply/BAT*")
	for _, b := range bats {
		num := func(n string) int64 { v, _ := strconv.ParseInt(lerTexto(filepath.Join(b, n)), 10, 64); return v / 1000 } // µWh → mWh
		x := SaudeBateria{Nome: filepath.Base(b), CapacidadeProjeto: num("energy_full_design"), CapacidadeAtual: num("energy_full")}
		if x.CapacidadeProjeto == 0 {
			x.CapacidadeProjeto, x.CapacidadeAtual = num("charge_full_design"), num("charge_full")
		}
		if c := num("cycle_count"); c > 0 {
			x.Ciclos = &c
		}
		if x.CapacidadeProjeto > 0 && x.CapacidadeAtual > 0 {
			s.Baterias = append(s.Baterias, x)
		}
	}
	s.Discos = discosSmart(ctx)
	if s.Discos == nil {
		s.Discos = []SaudeDisco{}
		s.Avisos = append(s.Avisos, "smartctl não instalado: sem a saúde dos discos (instale o pacote smartmontools)")
	}
	return s, nil
}

// discosSmart usa o smartctl quando existe (nil = não instalado)
func discosSmart(ctx context.Context) []SaudeDisco {
	bin, err := exec.LookPath("smartctl")
	if err != nil {
		return nil
	}
	var scan struct {
		Devices []struct{ Name string } `json:"devices"`
	}
	out, _ := exec.CommandContext(ctx, bin, "--scan", "-j").Output()
	if json.Unmarshal(out, &scan) != nil {
		return []SaudeDisco{}
	}
	r := []SaudeDisco{}
	for _, d := range scan.Devices {
		out, _ := exec.CommandContext(ctx, bin, "-j", "-a", d.Name).Output() // código de saída ≠ 0 também traz o JSON
		var x struct {
			Modelo  string                  `json:"model_name"`
			Rotacao *int64                  `json:"rotation_rate"`
			Tamanho struct{ Bytes uint64 }  `json:"user_capacity"`
			Status  *struct{ Passed bool }  `json:"smart_status"`
			Temp    struct{ Current int64 } `json:"temperature"`
			Ligado  struct{ Hours int64 }   `json:"power_on_time"`
			Nvme    *struct {
				PercentageUsed int64 `json:"percentage_used"`
			} `json:"nvme_smart_health_information_log"`
			Device struct{ Protocol string } `json:"device"`
		}
		if json.Unmarshal(out, &x) != nil || x.Modelo == "" {
			continue
		}
		sd := SaudeDisco{Nome: limitar(x.Modelo, 200), TamanhoBytes: x.Tamanho.Bytes, Barramento: x.Device.Protocol}
		if x.Nvme != nil || (x.Rotacao != nil && *x.Rotacao == 0) {
			sd.Tipo = "ssd"
		} else if x.Rotacao != nil {
			sd.Tipo = "hdd"
		}
		if x.Status != nil {
			sd.Situacao = "saudavel"
			if !x.Status.Passed {
				sd.Situacao = "falhando"
			}
			f := !x.Status.Passed
			sd.FalhaPrevista = &f
		}
		if x.Nvme != nil {
			sd.DesgastePct = &x.Nvme.PercentageUsed
		}
		if x.Temp.Current > 0 {
			sd.Temperatura = &x.Temp.Current
		}
		if x.Ligado.Hours > 0 {
			sd.HorasLigado = &x.Ligado.Hours
		}
		r = append(r, sd)
	}
	return r
}
