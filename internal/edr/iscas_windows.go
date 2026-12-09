//go:build windows

package edr

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// perfisUsuarios: C:\Users\<nome> com NTUSER.DAT (perfis de verdade; sem Public/Default)
func perfisUsuarios() []string {
	raiz := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	l, err := os.ReadDir(raiz)
	if err != nil {
		return nil
	}
	var r []string
	for _, d := range l {
		n := strings.ToLower(d.Name())
		if !d.IsDir() || n == "public" || n == "default" || n == "default user" || n == "all users" {
			continue
		}
		p := filepath.Join(raiz, d.Name())
		if _, err := os.Stat(filepath.Join(p, "NTUSER.DAT")); err == nil {
			r = append(r, p)
		}
	}
	return r
}

// raizesDados: raiz de cada disco FIXO que não é o do sistema (D:\, E:\… dos servidores de arquivos)
func raizesDados() []string {
	sis := strings.ToUpper(os.Getenv("SystemDrive"))
	mascara, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var r []string
	for i := 0; i < 26; i++ {
		if mascara&(1<<uint(i)) == 0 {
			continue
		}
		letra := string(rune('A'+i)) + ":"
		if letra == sis {
			continue
		}
		p, _ := windows.UTF16PtrFromString(letra + `\`)
		if windows.GetDriveType(p) == windows.DRIVE_FIXED {
			r = append(r, letra+`\`)
		}
	}
	return r
}

// ocultar: oculto + sistema, para a isca não aparecer nem com "Mostrar itens ocultos" ligado no Explorer
// (usuário apagava o "arquivo estranho"); só aparece desmarcando "Ocultar arquivos protegidos do sistema"
func ocultar(p string) {
	if u, err := windows.UTF16PtrFromString(p); err == nil {
		_ = windows.SetFileAttributes(u, windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM)
	}
}

func desocultar(p string) {
	if u, err := windows.UTF16PtrFromString(p); err == nil {
		_ = windows.SetFileAttributes(u, windows.FILE_ATTRIBUTE_NORMAL)
	}
}

// NaLixeira: a isca foi para a Lixeira (apagar pelo Explorer é mover para C:\$Recycle.Bin\<SID>\$R…,
// com um $I… que guarda o caminho original)? Devolve a conta dona da Lixeira. Ransomware não usa a Lixeira.
func NaLixeira(caminho string) (string, bool) {
	vol := filepath.VolumeName(caminho)
	if vol == "" {
		return "", false
	}
	l, _ := filepath.Glob(filepath.Join(vol+`\`, "$Recycle.Bin", "*", "$I*"))
	for _, f := range l {
		st, err := os.Stat(f)
		if err != nil || st.Size() > 4096 || time.Since(st.ModTime()) > 2*time.Hour {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil || !strings.EqualFold(caminhoOriginalLixeira(b), caminho) {
			continue
		}
		sidTxt := filepath.Base(filepath.Dir(f))
		if sid, err := windows.StringToSid(sidTxt); err == nil {
			if conta, dominio, _, err := sid.LookupAccount(""); err == nil {
				if dominio != "" {
					return dominio + `\` + conta, true
				}
				return conta, true
			}
		}
		return sidTxt, true
	}
	return "", false
}
