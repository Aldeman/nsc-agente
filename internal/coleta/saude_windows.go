//go:build windows

package coleta

import (
	"context"
	"fmt"
	"strings"

	"github.com/yusufpapurcu/wmi"
)

// PtrNil: valor NULL do WMI fica nil (desgaste 0% ≠ "não informado")
var wmiNulo = &wmi.Client{AllowMissingFields: true, PtrNil: true}

const nsArmazenamento = `root\Microsoft\Windows\Storage`

type msftDisco struct {
	DeviceId     string
	ObjectId     string
	FriendlyName string
	MediaType    uint16
	BusType      uint16
	HealthStatus uint16
	Size         uint64
}

type msftConfiabilidade struct {
	DeviceId               string
	Temperature            *int64
	TemperatureMax         *int64
	Wear                   *int64
	PowerOnHours           *int64
	ReadErrorsUncorrected  *int64
	WriteErrorsUncorrected *int64
}

var barramentos = map[uint16]string{1: "SCSI", 3: "ATA", 6: "Fibre Channel", 7: "USB", 8: "RAID", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 15: "Virtual", 17: "NVMe", 18: "SCM", 19: "UFS"}

func saude(context.Context) (any, error) {
	s := Saude{Discos: []SaudeDisco{}, Volumes: []Disco{}, Baterias: []SaudeBateria{}}
	aviso := func(f string, a ...any) { s.Avisos = append(s.Avisos, limitar(fmt.Sprintf(f, a...), 300)) }

	var discos []msftDisco
	if err := wmiNulo.Query("SELECT DeviceId, ObjectId, FriendlyName, MediaType, BusType, HealthStatus, Size FROM MSFT_PhysicalDisk", &discos, nil, nsArmazenamento); err != nil {
		aviso("MSFT_PhysicalDisk: %v", err)
	}
	conf := map[string]msftConfiabilidade{}
	var cs []msftConfiabilidade
	if err := wmiNulo.Query("SELECT DeviceId, Temperature, TemperatureMax, Wear, PowerOnHours, ReadErrorsUncorrected, WriteErrorsUncorrected FROM MSFT_StorageReliabilityCounter", &cs, nil, nsArmazenamento); err == nil {
		for _, c := range cs {
			conf[c.DeviceId] = c
		}
	}
	for _, d := range discos {
		if _, ok := conf[d.DeviceId]; !ok && d.ObjectId != "" {
			// a enumeração direta nem sempre devolve: pela associação do disco
			esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(d.ObjectId)
			var um []msftConfiabilidade
			q := fmt.Sprintf(`ASSOCIATORS OF {MSFT_PhysicalDisk.ObjectId="%s"} WHERE AssocClass = MSFT_PhysicalDiskToStorageReliabilityCounter`, esc)
			if wmiNulo.Query(q, &um, nil, nsArmazenamento) == nil && len(um) > 0 {
				conf[d.DeviceId] = um[0]
			}
		}
		x := SaudeDisco{Nome: limitar(strings.TrimSpace(d.FriendlyName), 200), Barramento: barramentos[d.BusType], TamanhoBytes: d.Size}
		switch d.MediaType {
		case 3:
			x.Tipo = "hdd"
		case 4:
			x.Tipo = "ssd"
		}
		switch d.HealthStatus {
		case 0:
			x.Situacao = "saudavel"
		case 1:
			x.Situacao = "alerta"
		case 2:
			x.Situacao = "falhando"
		}
		if c, ok := conf[d.DeviceId]; ok {
			x.DesgastePct, x.Temperatura, x.TemperaturaMax = c.Wear, positivo(c.Temperature), positivo(c.TemperatureMax)
			x.HorasLigado, x.ErrosLeitura, x.ErrosEscrita = c.PowerOnHours, c.ReadErrorsUncorrected, c.WriteErrorsUncorrected
		}
		if x.Barramento == "Virtual" || x.Barramento == "USB" && x.TamanhoBytes < 1<<30 {
			continue
		}
		s.Discos = append(s.Discos, x)
	}

	// previsão de falha do SMART (root\wmi): só sabemos "algum disco"; marca quando há um só
	var smart []struct {
		InstanceName   string
		PredictFailure bool
	}
	if wmi.QueryNamespace("SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus", &smart, `root\wmi`) == nil {
		for _, p := range smart {
			if p.PredictFailure {
				aviso("SMART prevê falha: %s", p.InstanceName)
			}
		}
		if len(smart) == 1 && len(s.Discos) == 1 {
			v := smart[0].PredictFailure
			s.Discos[0].FalhaPrevista = &v
		}
	}

	var vols []struct {
		DeviceID   string
		Size       uint64
		FreeSpace  uint64
		FileSystem string
	}
	_ = wmi.Query("SELECT DeviceID, Size, FreeSpace, FileSystem FROM Win32_LogicalDisk WHERE DriveType = 3", &vols)
	for _, v := range vols {
		if v.Size > 0 {
			s.Volumes = append(s.Volumes, Disco{Unidade: v.DeviceID, TotalBytes: v.Size, LivreBytes: v.FreeSpace, SistemaArquivos: v.FileSystem})
		}
	}

	s.Baterias = baterias()
	s.Log = logDoSistema()
	return s, nil
}

func positivo(p *int64) *int64 {
	if p == nil || *p <= 0 {
		return nil
	}
	return p
}

func baterias() []SaudeBateria {
	r := []SaudeBateria{}
	var proj []struct {
		InstanceName     string
		DeviceName       string
		DesignedCapacity uint32
	}
	if wmi.QueryNamespace("SELECT InstanceName, DeviceName, DesignedCapacity FROM BatteryStaticData", &proj, `root\wmi`) != nil {
		return r
	}
	var atual []struct {
		InstanceName        string
		FullChargedCapacity uint32
	}
	_ = wmi.QueryNamespace("SELECT InstanceName, FullChargedCapacity FROM BatteryFullChargedCapacity", &atual, `root\wmi`)
	var ciclos []struct {
		InstanceName string
		CycleCount   uint32
	}
	_ = wmi.QueryNamespace("SELECT InstanceName, CycleCount FROM BatteryCycleCount", &ciclos, `root\wmi`)
	for _, p := range proj {
		b := SaudeBateria{Nome: limitar(strings.TrimSpace(p.DeviceName), 100), CapacidadeProjeto: int64(p.DesignedCapacity)}
		for _, a := range atual {
			if a.InstanceName == p.InstanceName {
				b.CapacidadeAtual = int64(a.FullChargedCapacity)
			}
		}
		for _, c := range ciclos {
			if c.InstanceName == p.InstanceName && c.CycleCount > 0 {
				n := int64(c.CycleCount)
				b.Ciclos = &n
			}
		}
		if b.CapacidadeProjeto > 0 && b.CapacidadeAtual > 0 {
			r = append(r, b)
		}
	}
	return r
}

// contagens dos últimos 7 dias no log System que indicam hardware com problema
func logDoSistema() map[string]int {
	const semana = "TimeCreated[timediff(@SystemTime) <= 604800000]"
	consultas := map[string]string{
		"desligamentosInesperados": "Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41",
		"telasAzuis":               "Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001",
		"setoresRuins":             "Provider[@Name='disk'] and EventID=7",
		"falhasPaginacao":          "Provider[@Name='disk'] and EventID=51",
		"leiturasRepetidas":        "Provider[@Name='disk'] and EventID=153",
		"resetsControlador":        "(Provider[@Name='storahci'] or Provider[@Name='stornvme'] or Provider[@Name='iaStorAC']) and EventID=129",
		"ntfsCorrompido":           "Provider[@Name='Ntfs'] and (EventID=55 or EventID=98)",
		"errosHardware":            "Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (Level=1 or Level=2)",
	}
	r := map[string]int{}
	for k, q := range consultas {
		n, err := contarEventos("System", fmt.Sprintf("*[System[%s and %s]]", q, semana))
		if err != nil {
			return nil
		}
		r[k] = n
	}
	return r
}
