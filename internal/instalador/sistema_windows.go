//go:build windows

package instalador

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// verificarAssinatura: assinatura Authenticode pelo próprio Windows. Inválida/adulterada bloqueia;
// sem assinatura passa (o hash do manifesto oficial já conferiu), mas fica registrado.
func verificarAssinatura(arquivo string) (string, error) {
	caminho, err := windows.UTF16PtrFromString(arquivo)
	if err != nil {
		return "", err
	}
	info := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: caminho}
	dados := &windows.WinTrustData{
		Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		StateAction: windows.WTD_STATEACTION_VERIFY, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(info),
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, dados)
	dados.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, dados)
	switch {
	case err == nil:
		return "assinatura digital válida", nil
	case errors.Is(err, windows.Errno(windows.TRUST_E_NOSIGNATURE)):
		return "sem assinatura digital", nil
	default:
		return "", fmt.Errorf("assinatura digital do instalador inválida: %v", err)
	}
}

func executar(ctx context.Context, e *Escolhido, arquivo string) (int, string, error) {
	cctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	if e.Tipo == "msi" || e.Tipo == "wix" {
		msiexec := filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe")
		cmd = exec.CommandContext(cctx, msiexec, append([]string{"/i", arquivo}, e.Args...)...)
	} else {
		cmd = exec.CommandContext(cctx, arquivo, e.Args...)
	}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), limitar(string(out)), nil
	}
	if err != nil {
		return -1, "", err
	}
	return 0, limitar(string(out)), nil
}

func limitar(s string) string {
	if len(s) > 500 {
		return s[len(s)-500:]
	}
	return s
}
