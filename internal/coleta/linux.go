//go:build linux

package coleta

// Linux: o básico para a E2 (inventário, pacotes, reinicialização pendente). A postura completa
// do Linux vem na E4.

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func osRelease() map[string]string {
	m := map[string]string{}
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return m
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if k, v, ok := strings.Cut(s.Text(), "="); ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m
}

func lerTexto(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

func ultimoBoot() string {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return ""
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "btime "); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				return time.Unix(n, 0).Format(time.RFC3339)
			}
		}
	}
	return ""
}

func Identificar() Identidade {
	h, _ := os.Hostname()
	return Identidade{Hostname: h, SOFamilia: "linux", MachineGuid: lerTexto("/etc/machine-id"), UUIDPlaca: lerTexto("/sys/class/dmi/id/product_uuid")}
}

func UsuarioLogado() string {
	out, err := exec.Command("who").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if c := strings.Fields(l); len(c) > 0 {
			return c[0]
		}
	}
	return ""
}

func inventario(context.Context) (any, error) {
	h, _ := os.Hostname()
	r := osRelease()
	var u syscall.Utsname
	_ = syscall.Uname(&u)
	inv := Inventario{Hostname: h, UltimoBoot: ultimoBoot(),
		SO: SO{Familia: "linux", Nome: r["PRETTY_NAME"], Versao: r["VERSION_ID"], Build: utsTexto(u.Release[:]), Arquitetura: runtime.GOARCH}}
	inv.Hardware = Hardware{Fabricante: lerTexto("/sys/class/dmi/id/sys_vendor"), Modelo: lerTexto("/sys/class/dmi/id/product_name"), Nucleos: runtime.NumCPU()}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
				kb, _ := strconv.ParseUint(strings.Fields(v)[0], 10, 64)
				inv.Hardware.MemoriaBytes = kb * 1024
			}
		}
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "model name" {
				inv.Hardware.CPU = strings.TrimSpace(v)
				break
			}
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		inv.Discos = []Disco{{Unidade: "/", TotalBytes: st.Blocks * uint64(st.Bsize), LivreBytes: st.Bavail * uint64(st.Bsize)}}
	}
	inv.Rede = []Interface{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		x := Interface{Nome: i.Name, MAC: i.HardwareAddr.String()}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip == nil || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.To4() != nil {
				x.IPv4 = append(x.IPv4, ip.String())
			} else {
				x.IPv6 = append(x.IPv6, ip.String())
			}
		}
		if len(x.IPv4)+len(x.IPv6) > 0 {
			inv.Rede = append(inv.Rede, x)
		}
	}
	return inv, nil
}

func utsTexto(b []int8) string {
	s := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		s = append(s, byte(c))
	}
	return string(s)
}

func programas(ctx context.Context) (any, error) {
	lista := []Programa{}
	if out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			c := strings.SplitN(l, "\t", 3)
			if len(c) == 3 && c[0] != "" {
				lista = append(lista, Programa{Nome: c[0], Versao: limitar(c[1], 100), Fabricante: limitar(c[2], 300)})
			}
		}
	} else if out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			c := strings.SplitN(l, "\t", 3)
			if len(c) == 3 && c[0] != "" {
				lista = append(lista, Programa{Nome: c[0], Versao: limitar(c[1], 100), Fabricante: limitar(c[2], 300)})
			}
		}
	}
	sort.Slice(lista, func(i, j int) bool { return lista[i].Nome < lista[j].Nome })
	return lista, nil
}

type posturaLinux struct {
	SO             map[string]string `json:"so"`
	RebootPendente bool              `json:"rebootPendente"`
	UltimoBoot     string            `json:"ultimoBoot,omitempty"`
}

func postura(context.Context) (any, error) {
	r := osRelease()
	_, err := os.Stat("/var/run/reboot-required")
	return posturaLinux{SO: map[string]string{"nome": r["PRETTY_NAME"], "id": r["ID"], "versao": r["VERSION_ID"]},
		RebootPendente: err == nil, UltimoBoot: ultimoBoot()}, nil
}

// RetratoAjuda: no Linux ainda não há botão de ajuda
func RetratoAjuda(context.Context) map[string]any { h, _ := os.Hostname(); return map[string]any{"hostname": h} }
