//go:build windows

package coleta

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Acesso remoto fora de "Programas e Recursos": rodando agora, instalado como serviço ou
// executável solto em Downloads/Área de Trabalho (o AnyDesk "só o .exe" é o caso típico).

type AcessoRemoto struct {
	Nome    string `json:"nome"`
	Onde    string `json:"onde"` // processo | servico | arquivo
	Caminho string `json:"caminho,omitempty"`
}

func acessoRemoto() []AcessoRemoto {
	vistos := map[string]bool{}
	r := []AcessoRemoto{}
	add := func(nome, onde, caminho string) {
		k := nome + onde + strings.ToLower(caminho)
		if nome == "" || vistos[k] || len(r) >= 20 {
			return
		}
		vistos[k] = true
		r = append(r, AcessoRemoto{Nome: nome, Onde: onde, Caminho: limitar(caminho, 300)})
	}

	// processos em execução
	if snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); err == nil {
		var p windows.ProcessEntry32
		p.Size = uint32(unsafe.Sizeof(p))
		for err := windows.Process32First(snap, &p); err == nil; err = windows.Process32Next(snap, &p) {
			exe := windows.UTF16ToString(p.ExeFile[:])
			if nome := ehRemoto(exe); nome != "" {
				add(nome, "processo", caminhoDoProcesso(p.ProcessID, exe))
			}
		}
		windows.CloseHandle(snap)
	}

	// serviços
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS); err == nil {
		nomes, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range nomes {
			img, _ := regTexto(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+s, "ImagePath")
			if exe := executavelDe(img); exe != "" {
				if nome := ehRemoto(exe); nome != "" {
					add(nome, "servico", exe)
				}
			}
		}
	}

	// executáveis soltos nas pastas dos usuários
	raiz := os.Getenv("SystemDrive") + `\Users`
	perfis, _ := os.ReadDir(raiz)
	for _, pf := range perfis {
		if !pf.IsDir() {
			continue
		}
		for _, sub := range []string{"Downloads", "Desktop", `OneDrive\Desktop`, `OneDrive\Área de Trabalho`} {
			pasta := filepath.Join(raiz, pf.Name(), sub)
			itens, _ := os.ReadDir(pasta)
			for _, it := range itens {
				if it.IsDir() || !strings.HasSuffix(strings.ToLower(it.Name()), ".exe") {
					continue
				}
				if nome := ehRemoto(it.Name()); nome != "" {
					add(nome, "arquivo", filepath.Join(pasta, it.Name()))
				}
			}
		}
	}
	return r
}

func caminhoDoProcesso(pid uint32, padrao string) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return padrao
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return padrao
	}
	return windows.UTF16ToString(buf[:n])
}
