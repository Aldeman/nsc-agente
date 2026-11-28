//go:build windows

package ajuda

import (
	"os"
	"path/filepath"
)

// atalho no menu Iniciar de todos os usuários: abre o formulário no navegador padrão
func caminhoAtalho() string {
	return filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs`, "Pedir ajuda ao suporte.url")
}

func CriarAtalho(exe string) error {
	conteudo := "[InternetShortcut]\r\nURL=http://" + Endereco + "/ajuda\r\n"
	if exe != "" {
		conteudo += "IconFile=" + exe + "\r\nIconIndex=0\r\n"
	}
	if atual, err := os.ReadFile(caminhoAtalho()); err == nil && string(atual) == conteudo {
		return nil
	}
	return os.WriteFile(caminhoAtalho(), []byte(conteudo), 0o644)
}

func RemoverAtalho() { _ = os.Remove(caminhoAtalho()) }
