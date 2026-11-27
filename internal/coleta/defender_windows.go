//go:build windows

package coleta

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/yusufpapurcu/wmi"
)

func init() {
	// campos que não existem em versões mais antigas do Windows/Defender ficam zerados em vez de dar erro
	wmi.DefaultClient.AllowMissingFields = true
}

const nsDefender = `root\Microsoft\Windows\Defender`

type mpStatus struct {
	AMRunningMode                 string
	AMServiceEnabled              bool
	AntivirusEnabled              bool
	RealTimeProtectionEnabled     bool
	AntivirusSignatureVersion     string
	AntivirusSignatureLastUpdated time.Time
	AntivirusSignatureAge         uint32
	QuickScanAge                  uint32
	FullScanAge                   uint32
	IsTamperProtected             bool
	AMProductVersion              string
}

type mpDeteccao struct {
	ThreatID             int64
	InitialDetectionTime time.Time
	ThreatStatusID       uint32
	Resources            []string
	ProcessName          string
}

type mpAmeaca struct {
	ThreatID   int64
	ThreatName string
	SeverityID uint32
	IsActive   bool
}

type Deteccao struct {
	Nome       string   `json:"nome"`
	Severidade int      `json:"severidade,omitempty"`
	Quando     string   `json:"quando,omitempty"`
	Ativa      bool     `json:"ativa"`
	Situacao   int      `json:"situacao"`
	Recursos   []string `json:"recursos,omitempty"`
	Processo   string   `json:"processo,omitempty"`
}

type OutroAntivirus struct {
	Nome       string `json:"nome"`
	Ligado     bool   `json:"ligado"`
	Atualizado bool   `json:"atualizado"`
}

type Defender struct {
	Disponivel            bool             `json:"disponivel"`
	Modo                  string           `json:"modo,omitempty"` // Normal, Passive, EDR Block Mode…
	TempoReal             *bool            `json:"tempoReal"`
	AssinaturaVersao      string           `json:"assinaturaVersao,omitempty"`
	AssinaturaEm          string           `json:"assinaturaEm,omitempty"`
	AssinaturaIdadeDias   *int             `json:"assinaturaIdadeDias"`
	ScanRapidoIdadeDias   *int             `json:"scanRapidoIdadeDias"`
	ScanCompletoIdadeDias *int             `json:"scanCompletoIdadeDias"`
	ProtecaoAdulteracao   *bool            `json:"protecaoAdulteracao"`
	VersaoProduto         string           `json:"versaoProduto,omitempty"`
	OutrosAntivirus       []OutroAntivirus `json:"outrosAntivirus"`
	Deteccoes             []Deteccao       `json:"deteccoes"`
	Erro                  string           `json:"erro,omitempty"`
}

func idade(n uint32) *int {
	if n > 100_000 { // 4294967295 = nunca
		return nil
	}
	v := int(n)
	return &v
}

// situações que significam "não resolvida" (MSFT_MpThreatDetection.ThreatStatusID)
var situacaoAtiva = map[uint32]bool{1: true, 102: true, 103: true, 104: true, 105: true, 107: true}

func defender(context.Context) (any, error) {
	d := Defender{OutrosAntivirus: []OutroAntivirus{}, Deteccoes: []Deteccao{}}
	var st []mpStatus
	if err := wmi.QueryNamespace("SELECT * FROM MSFT_MpComputerStatus", &st, nsDefender); err != nil || len(st) == 0 {
		if err != nil {
			d.Erro = err.Error()
		}
	} else {
		s := st[0]
		d.Disponivel = s.AMServiceEnabled
		d.Modo = s.AMRunningMode
		d.TempoReal = bp(s.RealTimeProtectionEnabled)
		d.AssinaturaVersao = s.AntivirusSignatureVersion
		if !s.AntivirusSignatureLastUpdated.IsZero() {
			d.AssinaturaEm = s.AntivirusSignatureLastUpdated.Format(time.RFC3339)
		}
		d.AssinaturaIdadeDias = idade(s.AntivirusSignatureAge)
		d.ScanRapidoIdadeDias = idade(s.QuickScanAge)
		d.ScanCompletoIdadeDias = idade(s.FullScanAge)
		d.ProtecaoAdulteracao = bp(s.IsTamperProtected)
		d.VersaoProduto = s.AMProductVersion

		var ameacas []mpAmeaca
		_ = wmi.QueryNamespace("SELECT ThreatID, ThreatName, SeverityID, IsActive FROM MSFT_MpThreat", &ameacas, nsDefender)
		porID := map[int64]mpAmeaca{}
		for _, a := range ameacas {
			porID[a.ThreatID] = a
		}
		var dets []mpDeteccao
		_ = wmi.QueryNamespace("SELECT ThreatID, InitialDetectionTime, ThreatStatusID, Resources, ProcessName FROM MSFT_MpThreatDetection", &dets, nsDefender)
		limite := time.Now().AddDate(0, 0, -30)
		for _, x := range dets {
			if x.InitialDetectionTime.Before(limite) {
				continue
			}
			a := porID[x.ThreatID]
			nome := a.ThreatName
			if nome == "" {
				nome = fmt.Sprintf("ameaça %d", x.ThreatID)
			}
			rec := []string{}
			for _, r := range x.Resources {
				if i := strings.Index(r, ":_"); i >= 0 {
					r = r[i+2:]
				}
				if len(rec) < 5 {
					rec = append(rec, limitar(r, 300))
				}
			}
			d.Deteccoes = append(d.Deteccoes, Deteccao{
				Nome: limitar(nome, 200), Severidade: int(a.SeverityID), Quando: x.InitialDetectionTime.Format(time.RFC3339),
				Ativa: situacaoAtiva[x.ThreatStatusID] || a.IsActive, Situacao: int(x.ThreatStatusID), Recursos: rec,
				Processo: limitar(x.ProcessName, 300),
			})
		}
		sort.Slice(d.Deteccoes, func(i, j int) bool { return d.Deteccoes[i].Quando > d.Deteccoes[j].Quando })
		if len(d.Deteccoes) > 20 {
			d.Deteccoes = d.Deteccoes[:20]
		}
	}

	// outros antivírus registrados na Central de Segurança (só existe em estações, não em servidores)
	var av []struct {
		DisplayName  string
		ProductState uint32
	}
	if wmi.QueryNamespace("SELECT displayName, productState FROM AntiVirusProduct", &av, `root\SecurityCenter2`) == nil {
		for _, a := range av {
			if strings.Contains(strings.ToLower(a.DisplayName), "windows defender") || strings.Contains(strings.ToLower(a.DisplayName), "microsoft defender") {
				continue
			}
			d.OutrosAntivirus = append(d.OutrosAntivirus, OutroAntivirus{
				Nome: limitar(a.DisplayName, 200), Ligado: (a.ProductState>>8)&0xFF == 0x10, Atualizado: a.ProductState&0xFF == 0,
			})
		}
	}
	return d, nil
}
