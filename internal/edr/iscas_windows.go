//go:build windows

package edr

import (
	"os"
	"path/filepath"
	"strings"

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

func ocultar(p string) {
	if u, err := windows.UTF16PtrFromString(p); err == nil {
		_ = windows.SetFileAttributes(u, windows.FILE_ATTRIBUTE_HIDDEN)
	}
}

func desocultar(p string) {
	if u, err := windows.UTF16PtrFromString(p); err == nil {
		_ = windows.SetFileAttributes(u, windows.FILE_ATTRIBUTE_NORMAL)
	}
}
