//go:build windows

package coleta

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Ações do Defender pedidas pelo Central (lista fechada; quem valida é o pacote comandos).
// Usa o MpCmdRun.exe do próprio Windows, com argumentos fixos.

func mpcmdrun() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
}

func rodarMp(ctx context.Context, limite time.Duration, args ...string) (bool, string) {
	cctx, cancel := context.WithTimeout(ctx, limite)
	defer cancel()
	out, err := exec.CommandContext(cctx, mpcmdrun(), args...).CombinedOutput()
	saida := strings.TrimSpace(string(out))
	if len(saida) > 1500 {
		saida = "…" + saida[len(saida)-1500:]
	}
	if err != nil {
		return false, fmt.Sprintf("%v\n%s", err, saida)
	}
	return true, saida
}

func DefenderAtualizarAssinaturas(ctx context.Context) (bool, string) {
	return rodarMp(ctx, 15*time.Minute, "-SignatureUpdate")
}

func DefenderScan(ctx context.Context, completo bool) (bool, string) {
	if completo {
		return rodarMp(ctx, 12*time.Hour, "-Scan", "-ScanType", "2")
	}
	return rodarMp(ctx, 2*time.Hour, "-Scan", "-ScanType", "1")
}
