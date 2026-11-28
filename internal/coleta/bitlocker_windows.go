package coleta

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

const psChavesBitLocker = `$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-BitLockerVolume | ForEach-Object { $v = $_; $v.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { [pscustomobject]@{ volume = $v.MountPoint; id = $_.KeyProtectorId; chave = $_.RecoveryPassword } } })`

func chavesBitLocker(ctx context.Context) (any, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(cctx, sistema32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", psChavesBitLocker).Output()
	if err != nil {
		// edição sem BitLocker (Home) ou módulo ausente: nada a guardar
		msg := strings.TrimSpace(err.Error())
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return BitLockerChaves{Volumes: []ChaveBitLocker{}, Erro: msg}, nil
	}
	v, err := lerChavesBitLocker(out)
	if err != nil {
		return nil, err
	}
	return BitLockerChaves{Volumes: v}, nil
}
