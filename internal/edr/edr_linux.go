//go:build linux

package edr

import (
	"context"
	"errors"
)

// No Linux ainda não há EDR (Sysmon for Linux fica para depois)

var errSoWindows = errors.New("só existe no Windows")

func SituacaoSysmon(string) string                             { return "" }
func AtivarSysmon(context.Context, string) (string, error)     { return "", errSoWindows }
func DesativarSysmon(context.Context, string) (string, error)  { return "", errSoWindows }
func ConfigDesatualizada(string) bool                          { return false }
func EncerrarProcesso(int, string) (string, error)             { return "", errSoWindows }
func Isolada(string) ([]string, bool)                          { return nil, false }
func Isolar(context.Context, string, []string) (string, error) { return "", errSoWindows }
func Liberar(context.Context, string) (string, error)          { return "", errSoWindows }
