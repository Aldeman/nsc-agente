//go:build windows

package coleta

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ── auxiliares de registro ──

func regTexto(raiz registry.Key, caminho, nome string) (string, bool) {
	k, err := registry.OpenKey(raiz, caminho, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(nome)
	return strings.TrimSpace(v), err == nil
}

func regNumero(raiz registry.Key, caminho, nome string) (uint64, bool) {
	k, err := registry.OpenKey(raiz, caminho, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(nome)
	return v, err == nil
}

func regExiste(raiz registry.Key, caminho string) bool {
	k, err := registry.OpenKey(raiz, caminho, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

const versaoAtual = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// ── WMI ──

type w32OS struct {
	Caption        string
	Version        string
	BuildNumber    string
	OSArchitecture string
	InstallDate    time.Time
	LastBootUpTime time.Time
	ProductType    uint32
}

type w32CS struct {
	Name                string
	Domain              string
	PartOfDomain        bool
	Manufacturer        string
	Model               string
	UserName            string
	TotalPhysicalMemory uint64
}

func sistema() (w32OS, error) {
	var o []w32OS
	if err := wmi.Query("SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, ProductType FROM Win32_OperatingSystem", &o); err != nil || len(o) == 0 {
		return w32OS{}, fmt.Errorf("Win32_OperatingSystem: %v", err)
	}
	return o[0], nil
}

func computador() (w32CS, error) {
	var c []w32CS
	if err := wmi.Query("SELECT Name, Domain, PartOfDomain, Manufacturer, Model, UserName, TotalPhysicalMemory FROM Win32_ComputerSystem", &c); err != nil || len(c) == 0 {
		return w32CS{}, fmt.Errorf("Win32_ComputerSystem: %v", err)
	}
	return c[0], nil
}

func uuidPlaca() string {
	var p []struct{ UUID string }
	if wmi.Query("SELECT UUID FROM Win32_ComputerSystemProduct", &p) == nil && len(p) > 0 {
		u := strings.TrimSpace(p[0].UUID)
		if u != "" && u != "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF" && u != "00000000-0000-0000-0000-000000000000" {
			return u
		}
	}
	return ""
}

// ChassisTypes vem como lista de VT_I4: precisa ser []int32 (com []uint16 a biblioteca WMI entra em
// pânico ao converter cada elemento — foi o que derrubou o agente 0.2.1 no primeiro Windows real).
func ehNotebook() (notebook bool) {
	defer func() {
		if recover() != nil {
			notebook = false
		}
	}()
	var e []struct{ ChassisTypes []int32 }
	if wmi.Query("SELECT ChassisTypes FROM Win32_SystemEnclosure", &e) != nil {
		return false
	}
	for _, x := range e {
		for _, t := range x.ChassisTypes {
			switch t {
			case 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32:
				return true
			}
		}
	}
	return false
}

type w32Rede struct {
	Description          string
	MACAddress           string
	IPAddress            []string
	DefaultIPGateway     []string
	DNSServerSearchOrder []string
	DHCPEnabled          bool
	TcpipNetbiosOptions  uint32
}

func adaptadores() []w32Rede {
	var a []w32Rede
	_ = wmi.Query("SELECT Description, MACAddress, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled, TcpipNetbiosOptions FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = True", &a)
	return a
}

func nomeSO(o w32OS) string { return strings.TrimSpace(strings.TrimPrefix(o.Caption, "Microsoft ")) }

// Identificar devolve o necessário para a ativação.
func Identificar() Identidade {
	h, _ := os.Hostname()
	g, _ := regTexto(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	return Identidade{Hostname: h, SOFamilia: "windows", MachineGuid: g, UUIDPlaca: uuidPlaca()}
}

// UsuarioLogado: quem está no console (vazio se ninguém).
func UsuarioLogado() string {
	c, err := computador()
	if err != nil {
		return ""
	}
	return c.UserName
}

func inventario(context.Context) (any, error) {
	o, err := sistema()
	if err != nil {
		return nil, err
	}
	c, err := computador()
	if err != nil {
		return nil, err
	}
	inv := Inventario{Hostname: c.Name}
	if c.PartOfDomain {
		inv.Dominio = c.Domain
	}
	exib, _ := regTexto(registry.LOCAL_MACHINE, versaoAtual, "DisplayVersion")
	edicao, _ := regTexto(registry.LOCAL_MACHINE, versaoAtual, "EditionID")
	build := o.BuildNumber
	if ubr, ok := regNumero(registry.LOCAL_MACHINE, versaoAtual, "UBR"); ok {
		build = fmt.Sprintf("%s.%d", o.BuildNumber, ubr)
	}
	inv.SO = SO{Familia: "windows", Nome: nomeSO(o), Edicao: edicao, Versao: o.Version, VersaoExibicao: exib,
		Build: build, Arquitetura: o.OSArchitecture}
	if !o.InstallDate.IsZero() {
		inv.SO.InstaladoEm = o.InstallDate.Format(time.RFC3339)
	}
	if !o.LastBootUpTime.IsZero() {
		inv.UltimoBoot = o.LastBootUpTime.Format(time.RFC3339)
	}

	inv.Hardware = Hardware{Fabricante: c.Manufacturer, Modelo: c.Model, MemoriaBytes: c.TotalPhysicalMemory, Notebook: ehNotebook()}
	var bios []struct{ SerialNumber string }
	if wmi.Query("SELECT SerialNumber FROM Win32_BIOS", &bios) == nil && len(bios) > 0 {
		inv.Hardware.Serie = strings.TrimSpace(bios[0].SerialNumber)
	}
	var cpu []struct {
		Name          string
		NumberOfCores uint32
	}
	if wmi.Query("SELECT Name, NumberOfCores FROM Win32_Processor", &cpu) == nil {
		for _, p := range cpu {
			inv.Hardware.CPU = strings.TrimSpace(p.Name)
			inv.Hardware.Nucleos += int(p.NumberOfCores)
		}
	}

	var discos []struct {
		DeviceID   string
		Size       uint64
		FreeSpace  uint64
		FileSystem string
	}
	_ = wmi.Query("SELECT DeviceID, Size, FreeSpace, FileSystem FROM Win32_LogicalDisk WHERE DriveType = 3", &discos)
	inv.Discos = []Disco{}
	for _, d := range discos {
		if d.Size == 0 { // Google Drive, leitor de cartão vazio…
			continue
		}
		inv.Discos = append(inv.Discos, Disco{Unidade: d.DeviceID, TotalBytes: d.Size, LivreBytes: d.FreeSpace, SistemaArquivos: d.FileSystem})
	}

	inv.Rede = []Interface{}
	for _, a := range adaptadores() {
		i := Interface{Nome: limitar(a.Description, 300), MAC: a.MACAddress, Gateway: a.DefaultIPGateway, DNS: a.DNSServerSearchOrder}
		dhcp := a.DHCPEnabled
		i.DHCP = &dhcp
		for _, ip := range a.IPAddress {
			if strings.HasPrefix(strings.ToLower(ip), "fe80:") {
				continue
			}
			if strings.Contains(ip, ":") {
				i.IPv6 = append(i.IPv6, ip)
			} else {
				i.IPv4 = append(i.IPv4, ip)
			}
		}
		inv.Rede = append(inv.Rede, i)
	}
	return inv, nil
}

// ── programas: chaves Uninstall da máquina (64 e 32 bits) e de cada usuário com perfil carregado ──

func programas(context.Context) (any, error) {
	vistos := map[string]bool{}
	lista := []Programa{}
	ler := func(raiz registry.Key, caminho, escopo string) {
		k, err := registry.OpenKey(raiz, caminho, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			return
		}
		defer k.Close()
		nomes, _ := k.ReadSubKeyNames(-1)
		for _, n := range nomes {
			s, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			nome, _, _ := s.GetStringValue("DisplayName")
			sc, _, _ := s.GetIntegerValue("SystemComponent")
			pai, _, _ := s.GetStringValue("ParentKeyName")
			tipo, _, _ := s.GetStringValue("ReleaseType")
			ver, _, _ := s.GetStringValue("DisplayVersion")
			fab, _, _ := s.GetStringValue("Publisher")
			data, _, _ := s.GetStringValue("InstallDate")
			s.Close()
			nome = strings.TrimSpace(nome)
			if nome == "" || sc == 1 || pai != "" || strings.Contains(strings.ToLower(tipo), "update") || tipo == "Hotfix" {
				continue
			}
			p := Programa{Nome: limitar(nome, 300), Versao: limitar(strings.TrimSpace(ver), 100), Fabricante: limitar(strings.TrimSpace(fab), 300), Escopo: escopo}
			if len(data) == 8 {
				if _, err := time.Parse("20060102", data); err == nil {
					p.InstaladoEm = data[:4] + "-" + data[4:6] + "-" + data[6:]
				}
			}
			chave := p.Nome + "\x00" + p.Versao + "\x00" + p.Escopo
			if !vistos[chave] {
				vistos[chave] = true
				lista = append(lista, p)
			}
		}
	}
	const un = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	ler(registry.LOCAL_MACHINE, un, "maquina")
	ler(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "maquina")
	if u, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := u.ReadSubKeyNames(-1)
		u.Close()
		for _, sid := range sids {
			if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(sid, "_Classes") {
				continue
			}
			ler(registry.USERS, sid+`\`+un, nomeDoSID(sid))
		}
	}
	sort.Slice(lista, func(i, j int) bool { return strings.ToLower(lista[i].Nome) < strings.ToLower(lista[j].Nome) })
	return lista, nil
}

func nomeDoSID(s string) string {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return s
	}
	conta, dominio, _, err := sid.LookupAccount("")
	if err != nil {
		return s
	}
	return dominio + `\` + conta
}

// ── postura: fatos de segurança; cada um é independente (falhou → null, os outros seguem) ──

type adminLocal struct {
	Nome  string `json:"nome"`
	SID   string `json:"sid,omitempty"`
	Grupo bool   `json:"grupo,omitempty"`
}

type rdp struct {
	Habilitado bool `json:"habilitado"`
	NLA        bool `json:"nla"`
}

type soFatos struct {
	Nome     string `json:"nome"`
	Edicao   string `json:"edicao,omitempty"`
	Build    int    `json:"build"`
	Servidor bool   `json:"servidor"`
}

type Postura struct {
	SO                soFatos         `json:"so"`
	SMB1              *bool           `json:"smb1"`
	RDP               *rdp            `json:"rdp"`
	Firewall          map[string]bool `json:"firewall"`
	UAC               *bool           `json:"uac"`
	BitLocker         *string         `json:"bitlocker"`
	SecureBoot        *bool           `json:"secureBoot"`
	LLMNR             *bool           `json:"llmnr"`
	NetBIOS           *bool           `json:"netbios"`
	AdminsLocais      []adminLocal    `json:"adminsLocais"`
	AdminInternoAtivo *bool           `json:"adminInternoAtivo"`
	ConvidadoAtivo    *bool           `json:"convidadoAtivo"`
	UltimoBoot        *string         `json:"ultimoBoot"`
	RebootPendente    *bool           `json:"rebootPendente"`
	Notebook          *bool           `json:"notebook"`
	// Controle Inteligente de Aplicativos (Smart App Control): "ligado" bloqueia executáveis sem
	// assinatura reconhecida — inclusive o agente enquanto ele não for assinado
	ControleInteligente *string `json:"controleInteligente"`
	// acesso remoto fora de "Programas" (processo, serviço, executável solto)
	AcessoRemoto []AcessoRemoto `json:"acessoRemoto"`
}

func coletoresSO() []Coletor {
	return []Coletor{
		{Tipo: "defender", Intervalo: 15 * time.Minute, Coletar: defender},
		{Tipo: "saude", Intervalo: time.Hour, Coletar: saude},
		{Tipo: "atualizacoes", Intervalo: 6 * time.Hour, Coletar: atualizacoes, TempoMax: 20 * time.Minute},
		{Tipo: "bitlocker", Intervalo: 6 * time.Hour, Coletar: chavesBitLocker},
	}
}

func bp(b bool) *bool     { return &b }
func sp(s string) *string { return &s }

func postura(context.Context) (any, error) {
	o, err := sistema()
	if err != nil {
		return nil, err
	}
	p := Postura{}
	edicao, _ := regTexto(registry.LOCAL_MACHINE, versaoAtual, "EditionID")
	b, _ := strconv.Atoi(o.BuildNumber)
	p.SO = soFatos{Nome: nomeSO(o), Edicao: edicao, Build: b, Servidor: o.ProductType != 1}
	if !o.LastBootUpTime.IsZero() {
		p.UltimoBoot = sp(o.LastBootUpTime.Format(time.RFC3339))
	}
	p.Notebook = bp(ehNotebook())

	// SMBv1: recurso opcional; na falta, o parâmetro do servidor SMB
	var f []struct{ InstallState uint32 }
	if wmi.Query("SELECT InstallState FROM Win32_OptionalFeature WHERE Name = 'SMB1Protocol'", &f) == nil && len(f) > 0 {
		p.SMB1 = bp(f[0].InstallState == 1)
	} else if v, ok := regNumero(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1"); ok {
		p.SMB1 = bp(v != 0)
	}

	// RDP (a política do domínio vence a configuração local)
	const ts, tsPol = `SYSTEM\CurrentControlSet\Control\Terminal Server`, `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	negar, ok := regNumero(registry.LOCAL_MACHINE, tsPol, "fDenyTSConnections")
	if !ok {
		negar, ok = regNumero(registry.LOCAL_MACHINE, ts, "fDenyTSConnections")
	}
	if ok {
		nla, okN := regNumero(registry.LOCAL_MACHINE, tsPol, "UserAuthentication")
		if !okN {
			nla, _ = regNumero(registry.LOCAL_MACHINE, ts+`\WinStations\RDP-Tcp`, "UserAuthentication")
		}
		p.RDP = &rdp{Habilitado: negar == 0, NLA: nla == 1}
	}

	// firewall por perfil (política vence local)
	p.Firewall = map[string]bool{}
	for chave, nome := range map[string]string{"DomainProfile": "dominio", "StandardProfile": "privado", "PublicProfile": "publico"} {
		v, ok := regNumero(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\WindowsFirewall\`+chave, "EnableFirewall")
		if !ok {
			v, ok = regNumero(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+chave, "EnableFirewall")
		}
		if ok {
			p.Firewall[nome] = v == 1
		}
	}
	if len(p.Firewall) == 0 {
		p.Firewall = nil
	}

	lua, ok := regNumero(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA")
	p.UAC = bp(!ok || lua != 0)

	// BitLocker do disco do sistema; namespace ausente = edição sem BitLocker
	unidade := os.Getenv("SystemDrive")
	if unidade == "" {
		unidade = "C:"
	}
	var vol []struct{ ProtectionStatus uint32 }
	err = wmi.QueryNamespace("SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter = '"+unidade+"'", &vol, `root\CIMV2\Security\MicrosoftVolumeEncryption`)
	switch {
	case err == nil && len(vol) > 0 && vol[0].ProtectionStatus == 1:
		p.BitLocker = sp("ligado")
	case err == nil && len(vol) > 0:
		p.BitLocker = sp("desligado")
	case err != nil && strings.Contains(strings.ToLower(err.Error()), "invalid namespace"):
		p.BitLocker = sp("indisponivel")
	}

	if v, ok := regNumero(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"); ok {
		p.SecureBoot = bp(v == 1)
	} // sem o valor: desconhecido (null), não "desligado"

	m, ok := regNumero(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast")
	p.LLMNR = bp(!ok || m != 0)
	nb := false
	for _, a := range adaptadores() {
		if a.TcpipNetbiosOptions != 2 {
			nb = true
		}
	}
	p.NetBIOS = bp(nb)

	if adm, err := membrosAdministradores(); err == nil {
		p.AdminsLocais = adm
	}
	var contas []struct {
		SID      string
		Disabled bool
	}
	if wmi.Query("SELECT SID, Disabled FROM Win32_UserAccount WHERE LocalAccount = True AND (SID LIKE '%-500' OR SID LIKE '%-501')", &contas) == nil {
		for _, c := range contas {
			if strings.HasSuffix(c.SID, "-500") {
				p.AdminInternoAtivo = bp(!c.Disabled)
			} else {
				p.ConvidadoAtivo = bp(!c.Disabled)
			}
		}
	}

	if v, ok := regNumero(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\CI\Policy`, "VerifiedAndReputablePolicyState"); ok {
		switch v {
		case 0:
			p.ControleInteligente = sp("desligado")
		case 1:
			p.ControleInteligente = sp("ligado")
		case 2:
			p.ControleInteligente = sp("avaliacao")
		}
	} else {
		p.ControleInteligente = sp("indisponivel") // Windows 10 / Server: não existe
	}

	p.AcessoRemoto = acessoRemoto()

	p.RebootPendente = bp(
		regExiste(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
			regExiste(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`))
	return p, nil
}

// membros do grupo Administradores (S-1-5-32-544, nome traduzido conforme o idioma) via NetLocalGroupGetMembers
var (
	netapi                      = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = netapi.NewProc("NetLocalGroupGetMembers")
	procNetApiBufferFree        = netapi.NewProc("NetApiBufferFree")
)

type membroInfo2 struct {
	Sid           *windows.SID
	SidUsage      uint32
	DomainAndName *uint16
}

func membrosAdministradores() ([]adminLocal, error) {
	sidGrupo, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return nil, err
	}
	grupo, _, _, err := sidGrupo.LookupAccount("")
	if err != nil {
		return nil, err
	}
	nomeGrupo, _ := windows.UTF16PtrFromString(grupo)
	var buf *membroInfo2
	var lidos, total uint32
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(nomeGrupo)), 2,
		uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&lidos)), uintptr(unsafe.Pointer(&total)), 0)
	if r != 0 {
		return nil, fmt.Errorf("NetLocalGroupGetMembers: %d", r)
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	membros := []adminLocal{}
	for _, m := range unsafe.Slice(buf, lidos) {
		a := adminLocal{Grupo: m.SidUsage != 1} // 1 = SidTypeUser
		if m.Sid != nil {
			a.SID = m.Sid.String()
		}
		if m.DomainAndName != nil {
			a.Nome = windows.UTF16PtrToString(m.DomainAndName)
		}
		if a.Nome == "" {
			a.Nome = a.SID
		}
		membros = append(membros, a)
	}
	return membros, nil
}

// RetratoAjuda: a foto da máquina que vai junto com o pedido de ajuda
func RetratoAjuda(ctx context.Context) map[string]any {
	r := map[string]any{}
	if inv, err := inventario(ctx); err == nil {
		if i, ok := inv.(Inventario); ok {
			r["hostname"], r["discos"], r["memoriaBytes"], r["ultimoBoot"], r["rede"] = i.Hostname, i.Discos, i.Hardware.MemoriaBytes, i.UltimoBoot, i.Rede
		}
	}
	var so []struct{ FreePhysicalMemory uint64 }
	if wmi.Query("SELECT FreePhysicalMemory FROM Win32_OperatingSystem", &so) == nil && len(so) > 0 {
		r["memoriaLivreBytes"] = so[0].FreePhysicalMemory * 1024
	}
	var ps []struct {
		Name           string
		WorkingSetSize uint64
	}
	if wmi.Query("SELECT Name, WorkingSetSize FROM Win32_Process", &ps) == nil {
		por := map[string]uint64{}
		for _, p := range ps {
			por[p.Name] += p.WorkingSetSize
		}
		type pr struct {
			Nome  string `json:"nome"`
			Bytes uint64 `json:"bytes"`
		}
		var l []pr
		for n, b := range por {
			l = append(l, pr{n, b})
		}
		sort.Slice(l, func(i, j int) bool { return l[i].Bytes > l[j].Bytes })
		if len(l) > 10 {
			l = l[:10]
		}
		r["programasAbertos"] = l
	}
	return r
}
