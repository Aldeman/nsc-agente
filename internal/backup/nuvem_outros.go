//go:build !windows

package backup

// SoNaNuvem: arquivos "sob demanda" só existem no Windows
func SoNaNuvem(raizes []string) []string { return nil }
