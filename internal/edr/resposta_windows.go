//go:build windows

package edr

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// EncerrarProcesso confere que o PID ainda é o mesmo programa do alerta antes de encerrar
func EncerrarProcesso(pid int, imagem string) (string, error) {
	if Protegido(imagem) {
		return "", fmt.Errorf("%s é processo do sistema: não pode ser encerrado", filepath.Base(imagem))
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("processo %d não encontrado (já terminou?): %v", pid, err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", fmt.Errorf("ler o processo %d: %v", pid, err)
	}
	atual := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(atual, imagem) {
		return "", fmt.Errorf("o PID %d agora é outro programa (%s): nada foi encerrado", pid, atual)
	}
	if Protegido(atual) {
		return "", fmt.Errorf("%s é processo do sistema: não pode ser encerrado", filepath.Base(atual))
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return "", fmt.Errorf("encerrar: %v", err)
	}
	return fmt.Sprintf("processo %d (%s) encerrado", pid, filepath.Base(atual)), nil
}

// ── isolamento pelo firewall do Windows ──

const prefixoRegra = "NSControl Isolamento"

type estadoIsolamento struct {
	Desde      string          `json:"desde"`
	Permitidos []string        `json:"permitidos"`
	Firewall   map[string]bool `json:"firewall"` // perfil → estava ligado antes
}

func arquivoIsolamento(pasta string) string { return filepath.Join(pasta, "isolamento.json") }

// Isolada: a estação está isolada (devolve os IPs do Central para conectar sem DNS)
func Isolada(pasta string) ([]string, bool) {
	b, err := os.ReadFile(arquivoIsolamento(pasta))
	if err != nil {
		return nil, false
	}
	var e estadoIsolamento
	if json.Unmarshal(b, &e) != nil {
		return nil, true
	}
	return e.Permitidos, true
}

var perfis = map[string]string{"dominio": "DomainProfile", "privado": "StandardProfile", "publico": "PublicProfile"}

func firewallLigado(perfil string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+perfis[perfil], registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("EnableFirewall")
	return err == nil && v == 1
}

func servidoresDHCP() []string {
	var a []struct{ DHCPServer string }
	_ = wmi.Query("SELECT DHCPServer FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = True AND DHCPEnabled = True", &a)
	var r []string
	for _, x := range a {
		if ip := net.ParseIP(x.DHCPServer).To4(); ip != nil {
			r = append(r, ip.String())
		}
	}
	return r
}

func netsh(ctx context.Context, args ...string) error {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	_, err := rodar(ctx, time.Minute, exe, args...)
	return err
}

func removerRegras(ctx context.Context) {
	for _, n := range []string{"saida TCP", "saida UDP", "saida ICMP", "saida IPv6", "entrada TCP", "entrada UDP", "entrada ICMP", "entrada IPv6"} {
		_ = netsh(ctx, "advfirewall", "firewall", "delete", "rule", "name="+prefixoRegra+" - "+n)
	}
}

// Isolar bloqueia toda a rede da estação, menos o Central (centralIPs). DHCP continua funcionando
// para a máquina não perder o IP. Desfaz com Liberar (pelo Central) ou "nsc-agente liberar-isolamento".
func Isolar(ctx context.Context, pasta string, centralIPs []string) (string, error) {
	if len(centralIPs) == 0 {
		return "", fmt.Errorf("sem o IP do Central: isolamento cancelado para não perder o contato")
	}
	tcp, err := complementoIPv4(centralIPs)
	if err != nil {
		return "", err
	}
	udp, err := complementoIPv4(append(append([]string{"255.255.255.255"}, centralIPs...), servidoresDHCP()...))
	if err != nil {
		return "", err
	}
	anterior := map[string]bool{}
	for p := range perfis {
		anterior[p] = firewallLigado(p)
	}
	if _, ja := Isolada(pasta); !ja {
		b, _ := json.Marshal(estadoIsolamento{Desde: time.Now().Format(time.RFC3339), Permitidos: centralIPs, Firewall: anterior})
		if err := os.WriteFile(arquivoIsolamento(pasta), b, 0o600); err != nil {
			return "", err
		}
	}
	removerRegras(ctx)
	v6 := "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
	for _, r := range [][]string{
		{"saida TCP", "out", "TCP", tcp}, {"saida UDP", "out", "UDP", udp}, {"saida ICMP", "out", "ICMPv4", "any"}, {"saida IPv6", "out", "any", v6},
		{"entrada TCP", "in", "TCP", tcp}, {"entrada UDP", "in", "UDP", udp}, {"entrada ICMP", "in", "ICMPv4", "any"}, {"entrada IPv6", "in", "any", v6},
	} {
		if err := netsh(ctx, "advfirewall", "firewall", "add", "rule", "name="+prefixoRegra+" - "+r[0], "dir="+r[1], "action=block",
			"protocol="+r[2], "remoteip="+r[3], "profile=any", "enable=yes"); err != nil {
			removerRegras(ctx)
			_ = os.Remove(arquivoIsolamento(pasta))
			return "", fmt.Errorf("criar regra de isolamento: %v", err)
		}
	}
	if err := netsh(ctx, "advfirewall", "set", "allprofiles", "state", "on"); err != nil {
		return "", fmt.Errorf("ligar o firewall do Windows: %v", err)
	}
	aviso := ""
	for p := range perfis {
		if !firewallLigado(p) {
			aviso = " (atenção: um GPO mantém o firewall desligado em algum perfil — o isolamento pode não valer)"
		}
	}
	return "estação isolada: só fala com o Central" + aviso, nil
}

// Liberar desfaz o isolamento e devolve o firewall ao estado de antes
func Liberar(ctx context.Context, pasta string) (string, error) {
	b, err := os.ReadFile(arquivoIsolamento(pasta))
	removerRegras(ctx)
	if err == nil {
		var e estadoIsolamento
		if json.Unmarshal(b, &e) == nil {
			for p, ligado := range e.Firewall {
				if !ligado {
					_ = netsh(ctx, "advfirewall", "set", map[string]string{"dominio": "domainprofile", "privado": "privateprofile", "publico": "publicprofile"}[p], "state", "off")
				}
			}
		}
	}
	_ = os.Remove(arquivoIsolamento(pasta))
	return "isolamento removido: rede liberada", nil
}
