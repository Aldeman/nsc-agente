//go:build linux

package edr

// No Linux ainda não há EDR: sem iscas
func perfisUsuarios() []string { return nil }
func raizesDados() []string    { return nil }
func ocultar(string)           {}
func desocultar(string)        {}

func NaLixeira(string) (string, bool) { return "", false }
