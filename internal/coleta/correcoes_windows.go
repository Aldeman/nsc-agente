//go:build windows

package coleta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows/registry"
)

// valor de registro salvo para desfazer (Existe=false: o valor não existia e é apagado ao desfazer)
type regSalvo struct {
	Chave  string `json:"chave"`
	Nome   string `json:"nome"`
	Existe bool   `json:"existe"`
	Valor  uint64 `json:"valor"`
}

type estadoCorrecao struct {
	Em       string          `json:"em"`
	Registro []regSalvo      `json:"registro,omitempty"`
	Firewall map[string]bool `json:"firewall,omitempty"`
	Ativo    *bool           `json:"ativo,omitempty"` // SMBv1 instalado / Convidado ativo
}

func arqCorrecoes(pasta string) string { return filepath.Join(pasta, "correcoes.json") }

func lerCorrecoes(pasta string) map[string]estadoCorrecao {
	m := map[string]estadoCorrecao{}
	if b, err := os.ReadFile(arqCorrecoes(pasta)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func gravarCorrecoes(pasta string, m map[string]estadoCorrecao) error {
	b, _ := json.MarshalIndent(m, "", " ")
	return os.WriteFile(arqCorrecoes(pasta), b, 0o600)
}

func salvarReg(chave, nome string) regSalvo {
	v, ok := regNumero(registry.LOCAL_MACHINE, chave, nome)
	return regSalvo{Chave: chave, Nome: nome, Existe: ok, Valor: v}
}

func escreverDword(chave, nome string, v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, chave, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(nome, v)
}

func restaurarReg(r regSalvo) error {
	if r.Existe {
		return escreverDword(r.Chave, r.Nome, uint32(r.Valor))
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, r.Chave, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(r.Nome); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func comando(ctx context.Context, limite time.Duration, exe string, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, limite)
	defer cancel()
	out, err := exec.CommandContext(cctx, exe, args...).CombinedOutput()
	if err != nil {
		s := strings.TrimSpace(string(out))
		if len(s) > 400 {
			s = s[len(s)-400:]
		}
		return fmt.Errorf("%s: %v %s", filepath.Base(exe), err, s)
	}
	return nil
}

func sistema32(exe string) string { return filepath.Join(os.Getenv("SystemRoot"), "System32", exe) }

// chaves NetBT de cada placa de rede
func interfacesNetBT() []string {
	const base = `SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	nomes, _ := k.ReadSubKeyNames(-1)
	var r []string
	for _, n := range nomes {
		if strings.HasPrefix(n, "Tcpip_") {
			r = append(r, base+`\`+n)
		}
	}
	return r
}

const (
	chaveTS     = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	chaveLUA    = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	chaveDNSPol = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
)

// psConvidado: ativa/desativa a conta de SID ...-501 (o nome muda conforme o idioma)
func psConvidado(ctx context.Context, acao string) error {
	return comando(ctx, time.Minute, sistema32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command",
		"Get-LocalUser | Where-Object { $_.SID -like '*-501' } | "+acao+"-LocalUser")
}

// AplicarCorrecao aplica (ou desfaz) uma correção da lista fechada
func AplicarCorrecao(ctx context.Context, pasta, id string, desfazer bool) (bool, string) {
	nome, ok := Correcoes[id]
	if !ok {
		return false, "correção desconhecida"
	}
	salvas := lerCorrecoes(pasta)
	if desfazer {
		e, ok := salvas[id]
		if !ok {
			return false, "não há registro desta correção nesta máquina para desfazer"
		}
		var err error
		for _, r := range e.Registro {
			if err = restaurarReg(r); err != nil {
				break
			}
		}
		if err == nil && e.Firewall != nil {
			for perfil, ligado := range e.Firewall {
				if !ligado {
					err = comando(ctx, time.Minute, sistema32("netsh.exe"), "advfirewall", "set", map[string]string{"dominio": "domainprofile", "privado": "privateprofile", "publico": "publicprofile"}[perfil], "state", "off")
				}
			}
		}
		if err == nil && e.Ativo != nil && *e.Ativo {
			switch id {
			case "smb1":
				err = comando(ctx, 10*time.Minute, sistema32("dism.exe"), "/online", "/enable-feature", "/featurename:SMB1Protocol", "/all", "/norestart")
			case "convidado":
				err = psConvidado(ctx, "Enable")
			}
		}
		if err != nil {
			return false, "desfazer: " + err.Error()
		}
		delete(salvas, id)
		_ = gravarCorrecoes(pasta, salvas)
		return true, "desfeito: " + strings.ToLower(nome[:1]) + nome[1:]
	}

	e := estadoCorrecao{Em: time.Now().Format(time.RFC3339)}
	var err error
	aviso := ""
	switch id {
	case "llmnr_netbios":
		e.Registro = append(e.Registro, salvarReg(chaveDNSPol, "EnableMulticast"))
		for _, i := range interfacesNetBT() {
			e.Registro = append(e.Registro, salvarReg(i, "NetbiosOptions"))
		}
		if err = escreverDword(chaveDNSPol, "EnableMulticast", 0); err == nil {
			for _, i := range interfacesNetBT() {
				if err = escreverDword(i, "NetbiosOptions", 2); err != nil {
					break
				}
			}
		}
		aviso = " (vale para novas conexões; algumas placas só após reconectar a rede)"
	case "firewall":
		e.Firewall = map[string]bool{}
		for chave, n := range map[string]string{"DomainProfile": "dominio", "StandardProfile": "privado", "PublicProfile": "publico"} {
			v, _ := regNumero(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+chave, "EnableFirewall")
			e.Firewall[n] = v == 1
		}
		err = comando(ctx, time.Minute, sistema32("netsh.exe"), "advfirewall", "set", "allprofiles", "state", "on")
		for chave := range map[string]bool{"DomainProfile": true, "StandardProfile": true, "PublicProfile": true} {
			if v, ok := regNumero(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\WindowsFirewall\`+chave, "EnableFirewall"); ok && v == 0 {
				aviso = " — atenção: um GPO do domínio mantém o firewall desligado em algum perfil"
			}
		}
	case "smb1":
		var f []struct{ InstallState uint32 }
		ativo := false
		if wmi.Query("SELECT InstallState FROM Win32_OptionalFeature WHERE Name = 'SMB1Protocol'", &f) == nil && len(f) > 0 {
			ativo = f[0].InstallState == 1
		}
		e.Ativo = &ativo
		e.Registro = append(e.Registro, salvarReg(`SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1"))
		err = escreverDword(`SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1", 0)
		if err == nil && ativo {
			err = comando(ctx, 10*time.Minute, sistema32("dism.exe"), "/online", "/disable-feature", "/featurename:SMB1Protocol", "/norestart")
			if err != nil && strings.Contains(err.Error(), "3010") {
				err = nil
			}
		}
		aviso = " (termina de valer após reiniciar)"
	case "convidado":
		var c []struct{ Disabled bool }
		ativo := false
		if wmi.Query("SELECT Disabled FROM Win32_UserAccount WHERE LocalAccount = True AND SID LIKE '%-501'", &c) == nil && len(c) > 0 {
			ativo = !c[0].Disabled
		}
		e.Ativo = &ativo
		err = psConvidado(ctx, "Disable")
	case "rdp_nla":
		e.Registro = append(e.Registro, salvarReg(chaveTS, "UserAuthentication"))
		err = escreverDword(chaveTS, "UserAuthentication", 1)
	case "uac":
		e.Registro = append(e.Registro, salvarReg(chaveLUA, "EnableLUA"))
		err = escreverDword(chaveLUA, "EnableLUA", 1)
		aviso = " (vale após reiniciar)"
	}
	if err != nil {
		// volta o que já foi mexido
		for _, r := range e.Registro {
			_ = restaurarReg(r)
		}
		return false, err.Error()
	}
	if _, ja := salvas[id]; !ja { // reaplicar não perde o estado original
		salvas[id] = e
	}
	if err := gravarCorrecoes(pasta, salvas); err != nil {
		return false, "correção aplicada, mas o registro para desfazer falhou: " + err.Error()
	}
	return true, nome + aviso
}
