//go:build linux

package coleta

import (
	"context"
	"errors"
	"time"
)

// No Linux não há Defender nem Windows Update; atualizações de pacotes entram na E4.

type Evento struct {
	Origem   string            `json:"origem"`
	Registro uint64            `json:"registro"`
	EventoID int               `json:"eventoId"`
	Em       string            `json:"em"`
	Dados    map[string]string `json:"dados"`
}

func coletoresSO() []Coletor { return coletoresSaude() }

func Eventos(desde uint64, _ bool) ([]Evento, uint64, error) { return nil, desde, nil }

var errSoWindows = errors.New("só existe no Windows")

func DefenderAtualizarAssinaturas(context.Context) (bool, string) { return false, errSoWindows.Error() }

func DefenderScan(context.Context, bool) (bool, string) { return false, errSoWindows.Error() }

func InstalarAtualizacoesWindows(context.Context) (bool, string) { return false, errSoWindows.Error() }

// ModoUSB: no Linux ainda não há controle de periféricos ("" = não informa)
func ModoUSB() string { return "" }

func AplicarUSB(string, string) (bool, string) {
	return false, "controle de USB ainda não existe no Linux"
}

func EventosUSB(desde uint64, _ bool) ([]Evento, uint64, error) { return nil, desde, nil }

func LerCanal(string, string, string, uint64, bool, map[string]bool, func(*Evento) bool) ([]Evento, uint64, error) {
	return nil, 0, nil
}

func UltimoRegistro(string) uint64 { return 0 }

func AplicarCorrecao(context.Context, string, string, bool) (bool, string) {
	return false, errSoWindows.Error()
}

func EventoRecenteCom(string, string, string, string, string, time.Duration) map[string]string { return nil }

func ExecutarConsultaEstacao(context.Context, ConsultaEstacao) (map[string]any, error) {
	return nil, errSoWindows
}
