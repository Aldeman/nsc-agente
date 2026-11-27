package estado

import (
	"os"

	"golang.org/x/sys/windows"
)

const PastaPadrao = `C:\ProgramData\NSControl\Agente`

// só SYSTEM e Administradores, sem herdar permissões da pasta de cima
const sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func prepararPasta(p string) error {
	if err := os.MkdirAll(p, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
