package estado

import "os"

const PastaPadrao = "/var/lib/nscontrol-agente"

func prepararPasta(p string) error {
	if err := os.MkdirAll(p, 0o700); err != nil {
		return err
	}
	return os.Chmod(p, 0o700)
}
