//go:build windows

package edr

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

// Sysmon (Sysinternals/Microsoft, gratuito): baixado do site oficial na hora de instalar — o
// NSControl não redistribui o binário. Conferido pela assinatura digital da Microsoft.

const urlSysmon = "https://download.sysinternals.com/files/Sysmon.zip"

func hashConfig() string {
	h := sha256.Sum256(configSysmon())
	return hex.EncodeToString(h[:])
}

func marcador(pasta string) string {
	return filepath.Join(pasta, "sysmon", "instalado-pelo-agente.txt")
}

// servicoSysmon: nome do serviço e executável instalado (o Sysmon se copia para C:\Windows)
func servicoSysmon() (string, string) {
	for _, n := range []string{"Sysmon64", "Sysmon", "Sysmon64a"} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		img, _, _ := k.GetStringValue("ImagePath")
		k.Close()
		return n, strings.Trim(img, `"`)
	}
	return "", ""
}

// SituacaoSysmon: ausente | nsc (instalado e configurado pelo agente) | outro (de terceiros: não mexemos)
func SituacaoSysmon(pasta string) string {
	nome, _ := servicoSysmon()
	if nome == "" {
		return "ausente"
	}
	if _, err := os.Stat(marcador(pasta)); err == nil {
		return "nsc"
	}
	return "outro"
}

func rodar(ctx context.Context, limite time.Duration, exe string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, limite)
	defer cancel()
	out, err := exec.CommandContext(cctx, exe, args...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if len(s) > 800 {
		s = s[len(s)-800:]
	}
	if err != nil {
		return s, fmt.Errorf("%s: %v %s", filepath.Base(exe), err, s)
	}
	return s, nil
}

// assinadoPelaMicrosoft: assinatura válida E emitida para a Microsoft (não basta "estar assinado")
func assinadoPelaMicrosoft(ctx context.Context, arquivo string) error {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	script := "$s = Get-AuthenticodeSignature -LiteralPath $env:NSC_ARQUIVO; '{0}|{1}' -f $s.Status, $s.SignerCertificate.Subject"
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, ps, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "NSC_ARQUIVO="+arquivo)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("conferir assinatura: %v", err)
	}
	r := strings.TrimSpace(string(out))
	status, assinante, _ := strings.Cut(r, "|")
	if status != "Valid" || !strings.Contains(assinante, "O=Microsoft Corporation") {
		return fmt.Errorf("assinatura do Sysmon não confere (%s)", r)
	}
	return nil
}

func baixarSysmon(ctx context.Context, destino string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, urlSysmon, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("baixar o Sysmon: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("baixar o Sysmon: HTTP %d", resp.StatusCode)
	}
	zipPath := filepath.Join(destino, "Sysmon.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(f, io.LimitReader(resp.Body, 40<<20))
	f.Close()
	if err != nil {
		return "", err
	}
	defer os.Remove(zipPath)
	nomeExe := map[string]string{"amd64": "Sysmon64.exe", "arm64": "Sysmon64a.exe", "386": "Sysmon.exe"}[runtime.GOARCH]
	z, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer z.Close()
	for _, e := range z.File {
		if !strings.EqualFold(e.Name, nomeExe) {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return "", err
		}
		exe := filepath.Join(destino, nomeExe)
		out, err := os.Create(exe)
		if err == nil {
			_, err = io.Copy(out, io.LimitReader(r, 40<<20))
			out.Close()
		}
		r.Close()
		if err != nil {
			return "", err
		}
		return exe, nil
	}
	return "", fmt.Errorf("%s não está no pacote do Sysmon", nomeExe)
}

// AtivarSysmon instala (se ausente) ou atualiza a configuração (se é nosso). Sysmon de terceiros fica como está.
func AtivarSysmon(ctx context.Context, pasta string) (string, error) {
	if len(configSysmon()) == 0 {
		return "", errors.New("aguardando a configuração do Sysmon enviada pelo Central")
	}
	dir := filepath.Join(pasta, "sysmon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	cfg := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(cfg, configSysmon(), 0o600); err != nil {
		return "", err
	}
	defer ajustarLog(ctx)
	switch SituacaoSysmon(pasta) {
	case "outro":
		return "Sysmon já instalado por terceiros: mantida a configuração existente; o agente usa os eventos dele", nil
	case "nsc":
		atual, _ := os.ReadFile(marcador(pasta))
		if strings.TrimSpace(string(atual)) == hashConfig() {
			return "Sysmon já ativo com a configuração atual", nil
		}
		_, img := servicoSysmon()
		obs := ""
		if _, err := rodar(ctx, 2*time.Minute, img, "-c", cfg); err != nil {
			// Sysmon antigo não conhece a regra de exclusão das iscas (evento 26): aplica sem ela
			if err2 := os.WriteFile(cfg, configSysmonSemExclusao(), 0o600); err2 != nil {
				return "", err
			}
			if _, err2 := rodar(ctx, 2*time.Minute, img, "-c", cfg); err2 != nil {
				return "", err
			}
			obs = " (sem a regra de exclusão das iscas: " + err.Error() + ")"
		}
		// marca a configuração completa como aplicada mesmo no plano B: não reaplica em laço
		return "configuração do Sysmon atualizada" + obs, os.WriteFile(marcador(pasta), []byte(hashConfig()), 0o600)
	}
	exe, err := baixarSysmon(ctx, dir)
	if err != nil {
		return "", err
	}
	defer os.Remove(exe)
	if err := assinadoPelaMicrosoft(ctx, exe); err != nil {
		return "", err
	}
	if _, err := rodar(ctx, 5*time.Minute, exe, "-accepteula", "-i", cfg); err != nil {
		if nome, _ := servicoSysmon(); nome != "" {
			return "", err
		}
		if err2 := os.WriteFile(cfg, configSysmonSemExclusao(), 0o600); err2 != nil {
			return "", err
		}
		if _, err2 := rodar(ctx, 5*time.Minute, exe, "-accepteula", "-i", cfg); err2 != nil {
			return "", err
		}
	}
	if nome, _ := servicoSysmon(); nome == "" {
		return "", errors.New("o Sysmon não ficou instalado")
	}
	return "Sysmon instalado e configurado", os.WriteFile(marcador(pasta), []byte(hashConfig()), 0o600)
}

// DesativarSysmon remove só o Sysmon que o agente instalou
func DesativarSysmon(ctx context.Context, pasta string) (string, error) {
	if SituacaoSysmon(pasta) != "nsc" {
		return "nada a remover (Sysmon ausente ou de terceiros)", nil
	}
	_, img := servicoSysmon()
	if _, err := rodar(ctx, 3*time.Minute, img, "-u", "force"); err != nil {
		return "", err
	}
	_ = os.Remove(marcador(pasta))
	return "Sysmon removido", nil
}

// ConfigDesatualizada: o Central mandou uma configuração do Sysmon diferente da aplicada
func ConfigDesatualizada(pasta string) bool {
	if len(configSysmon()) == 0 || SituacaoSysmon(pasta) != "nsc" {
		return false
	}
	atual, _ := os.ReadFile(marcador(pasta))
	return strings.TrimSpace(string(atual)) != hashConfig()
}

// ajustarLog: log do Sysmon com 256 MB (o padrão de 64 MB guarda poucas horas de DNS de uma estação
// movimentada, e a Busca do Central olha até 7 dias para trás)
func ajustarLog(ctx context.Context) {
	_, _ = rodar(ctx, time.Minute, "wevtutil.exe", "sl", "Microsoft-Windows-Sysmon/Operational", "/ms:268435456")
}
