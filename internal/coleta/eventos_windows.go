//go:build windows

package coleta

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Eventos do Defender lidos do log do Windows (canal Operational), pelo EventRecordID: só o que é novo.

const canalDefender = "Microsoft-Windows-Windows Defender/Operational"

var (
	wevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtRenderEventXML        = 1
	errNoMoreItems           = syscall.Errno(259)
	errInsufficientBuffer    = syscall.Errno(122)
	errChannelNotFound       = syscall.Errno(15007)
)

type Evento struct {
	Origem   string            `json:"origem"`
	Registro uint64            `json:"registro"`
	EventoID int               `json:"eventoId"`
	Em       string            `json:"em"`
	Dados    map[string]string `json:"dados"`
}

type xmlEvento struct {
	System struct {
		EventID       int    `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Valor string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

var camposUteis = map[string]bool{
	"Threat Name": true, "Severity Name": true, "Category Name": true, "Path": true, "Detection User": true,
	"Process Name": true, "Action Name": true, "Error Description": true, "Old Value": true, "New Value": true,
	"Feature Name": true,
}

// Eventos devolve os eventos de segurança com EventRecordID > desde (na 1ª vez, os dos últimos 7 dias)
// e o maior EventRecordID visto.
func Eventos(desde uint64, primeira bool) ([]Evento, uint64, error) {
	return LerCanal(canalDefender, "defender", "EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=2001", desde, primeira, camposUteis, nil)
}

const canalParticao = "Microsoft-Windows-Partition/Diagnostic"

var camposUsb = map[string]bool{"Manufacturer": true, "Model": true, "SerialNumber": true, "Capacity": true, "BusType": true}

// EventosUSB: disco USB conectado (Partition/Diagnostic 1006 com barramento USB e capacidade > 0;
// a desconexão gera o mesmo evento com capacidade 0). Leva junto a política em vigor no momento.
func EventosUSB(desde uint64, primeira bool) ([]Evento, uint64, error) {
	modo := ModoUSB()
	return LerCanal(canalParticao, "usb", "EventID=1006", desde, primeira, camposUsb, func(ev *Evento) bool {
		if ev.Dados["BusType"] != "7" || ev.Dados["Capacity"] == "" || ev.Dados["Capacity"] == "0" {
			return false
		}
		ev.Dados["politica"] = modo
		return true
	})
}

// LerCanal lê os eventos novos de um canal (EventRecordID > desde; na 1ª vez, os dos últimos 7 dias).
// campos nil = todos os do EventData; filtrar decide o que entra (o maior registro avança mesmo assim).
func LerCanal(nomeCanal, origem, ids string, desde uint64, primeira bool, campos map[string]bool, filtrar func(*Evento) bool) ([]Evento, uint64, error) {
	filtro := fmt.Sprintf("EventRecordID > %d", desde)
	if primeira {
		filtro = "TimeCreated[timediff(@SystemTime) <= 604800000]"
	}
	consulta := fmt.Sprintf("*[System[(%s) and %s]]", ids, filtro)
	canal, _ := windows.UTF16PtrFromString(nomeCanal)
	q, _ := windows.UTF16PtrFromString(consulta)
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(canal)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryForwardDirection)
	if h == 0 {
		if errors.Is(err, errChannelNotFound) {
			return nil, desde, nil // canal inexistente (ex.: servidor sem Defender)
		}
		return nil, desde, fmt.Errorf("EvtQuery: %v", err)
	}
	defer procEvtClose.Call(h)

	maior := desde
	var r []Evento
	handles := make([]uintptr, 32)
	for len(r) < 200 {
		var lidos uint32
		ok, _, err := procEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 1000, 0, uintptr(unsafe.Pointer(&lidos)))
		if ok == 0 {
			if errors.Is(err, errNoMoreItems) {
				break
			}
			return r, maior, fmt.Errorf("EvtNext: %v", err)
		}
		for _, eh := range handles[:lidos] {
			if ev, err := renderizar(eh, origem, campos); err == nil {
				if ev.Registro > maior {
					maior = ev.Registro
				}
				if filtrar == nil || filtrar(&ev) {
					r = append(r, ev)
				}
			}
			procEvtClose.Call(eh)
		}
	}
	return r, maior, nil
}

func renderizar(eh uintptr, origem string, campos map[string]bool) (Evento, error) {
	var usado, props uint32
	procEvtRender.Call(0, eh, evtRenderEventXML, 0, 0, uintptr(unsafe.Pointer(&usado)), uintptr(unsafe.Pointer(&props)))
	if usado == 0 || usado > 1<<20 {
		return Evento{}, fmt.Errorf("evento sem conteúdo")
	}
	buf := make([]uint16, usado/2+1)
	ok, _, err := procEvtRender.Call(0, eh, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&usado)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 {
		return Evento{}, err
	}
	var x xmlEvento
	if err := xml.Unmarshal([]byte(windows.UTF16ToString(buf)), &x); err != nil {
		return Evento{}, err
	}
	ev := Evento{Origem: origem, Registro: x.System.EventRecordID, EventoID: x.System.EventID, Em: x.System.TimeCreated.SystemTime, Dados: map[string]string{}}
	if campos == nil {
		ev.Dados["EventID"] = fmt.Sprint(x.System.EventID)
	}
	for _, d := range x.Data {
		if campos == nil || campos[d.Name] {
			ev.Dados[d.Name] = limitar(d.Valor, 2000)
		}
	}
	return ev, nil
}

// contarEventos conta (até 1000) os eventos do canal que casam com a consulta XPath
func contarEventos(canal, consulta string) (int, error) {
	c, _ := windows.UTF16PtrFromString(canal)
	q, _ := windows.UTF16PtrFromString(consulta)
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryForwardDirection)
	if h == 0 {
		return 0, fmt.Errorf("EvtQuery %s: %v", canal, err)
	}
	defer procEvtClose.Call(h)
	n := 0
	handles := make([]uintptr, 64)
	for n < 1000 {
		var lidos uint32
		ok, _, err := procEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 1000, 0, uintptr(unsafe.Pointer(&lidos)))
		if ok == 0 {
			if errors.Is(err, errNoMoreItems) {
				break
			}
			return n, fmt.Errorf("EvtNext: %v", err)
		}
		for _, eh := range handles[:lidos] {
			procEvtClose.Call(eh)
		}
		n += int(lidos)
	}
	return n, nil
}

// UltimoRegistro: o maior EventRecordID do canal (0 se vazio ou inexistente) — para começar a ler
// "de agora" sem varrer o histórico
func UltimoRegistro(canal string) uint64 {
	c, _ := windows.UTF16PtrFromString(canal)
	q, _ := windows.UTF16PtrFromString("*")
	const reverso = 0x200
	h, _, _ := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|reverso)
	if h == 0 {
		return 0
	}
	defer procEvtClose.Call(h)
	handles := make([]uintptr, 1)
	var lidos uint32
	if ok, _, _ := procEvtNext.Call(h, 1, uintptr(unsafe.Pointer(&handles[0])), 1000, 0, uintptr(unsafe.Pointer(&lidos))); ok == 0 || lidos == 0 {
		return 0
	}
	defer procEvtClose.Call(handles[0])
	ev, err := renderizar(handles[0], "", map[string]bool{})
	if err != nil {
		return 0
	}
	return ev.Registro
}

// EventoRecenteCom: o evento mais recente do canal (IDs informados, últimos `janela`) cujo campo
// contém o texto (sem diferenciar maiúsculas), ignorando os do próprio agente (Image = ignorar).
// Usado para achar o programa que mexeu numa isca.
func EventoRecenteCom(canal, ids, campo, contem, ignorar string, janela time.Duration) map[string]string {
	c, _ := windows.UTF16PtrFromString(canal)
	q, _ := windows.UTF16PtrFromString(fmt.Sprintf("*[System[(%s) and TimeCreated[timediff(@SystemTime) <= %d]]]", ids, janela.Milliseconds()))
	const reverso = 0x200
	h, _, _ := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|reverso)
	if h == 0 {
		return nil
	}
	defer procEvtClose.Call(h)
	alvo := strings.ToLower(contem)
	handles := make([]uintptr, 32)
	vistos := 0
	for vistos < 500 {
		var lidos uint32
		if ok, _, _ := procEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 1000, 0, uintptr(unsafe.Pointer(&lidos))); ok == 0 || lidos == 0 {
			return nil
		}
		var achado map[string]string
		for _, eh := range handles[:lidos] {
			if achado == nil {
				if ev, err := renderizar(eh, "", nil); err == nil && strings.Contains(strings.ToLower(ev.Dados[campo]), alvo) &&
					(ignorar == "" || !strings.EqualFold(ev.Dados["Image"], ignorar)) {
					achado = ev.Dados
				}
			}
			procEvtClose.Call(eh)
		}
		if achado != nil {
			return achado
		}
		vistos += int(lidos)
	}
	return nil
}

const canalSysmon = "Microsoft-Windows-Sysmon/Operational"

// ExecutarConsultaEstacao procura no log do Sysmon (DNS = 22, conexão = 3) da janela pedida
func ExecutarConsultaEstacao(ctx context.Context, c ConsultaEstacao) (map[string]any, error) {
	if err := c.Validar(); err != nil {
		return nil, err
	}
	desde, _ := time.Parse(time.RFC3339, c.Desde)
	ate, _ := time.Parse(time.RFC3339, c.Ate)
	ch, _ := windows.UTF16PtrFromString(canalSysmon)
	q, _ := windows.UTF16PtrFromString(fmt.Sprintf("*[System[(EventID=22 or EventID=3) and TimeCreated[@SystemTime>='%s' and @SystemTime<='%s']]]",
		desde.UTC().Format("2006-01-02T15:04:05.000Z"), ate.UTC().Format("2006-01-02T15:04:05.000Z")))
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryForwardDirection)
	if h == 0 {
		if errors.Is(err, errChannelNotFound) {
			return nil, fmt.Errorf("Sysmon não instalado nesta estação (ligue o EDR)")
		}
		return nil, fmt.Errorf("EvtQuery: %v", err)
	}
	defer procEvtClose.Call(h)
	var casados []map[string]string
	lidos := 0
	handles := make([]uintptr, 64)
	for lidos < 200000 && ctx.Err() == nil {
		var n uint32
		if ok, _, _ := procEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 2000, 0, uintptr(unsafe.Pointer(&n))); ok == 0 || n == 0 {
			break
		}
		for _, eh := range handles[:n] {
			if ev, err := renderizar(eh, "", nil); err == nil {
				if ok, _ := c.casa(ev.Dados); ok {
					casados = append(casados, ev.Dados)
				}
			}
			procEvtClose.Call(eh)
		}
		lidos += int(n)
	}
	// o log do Sysmon é circular: o evento mais antigo diz até onde dá para olhar
	return map[string]any{"programas": agregarConsulta(c, casados), "eventosLidos": lidos, "maisAntigo": maisAntigo(canalSysmon)}, nil
}

func maisAntigo(canal string) string {
	c, _ := windows.UTF16PtrFromString(canal)
	q, _ := windows.UTF16PtrFromString("*")
	h, _, _ := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryForwardDirection)
	if h == 0 {
		return ""
	}
	defer procEvtClose.Call(h)
	handles := make([]uintptr, 1)
	var n uint32
	if ok, _, _ := procEvtNext.Call(h, 1, uintptr(unsafe.Pointer(&handles[0])), 1000, 0, uintptr(unsafe.Pointer(&n))); ok == 0 || n == 0 {
		return ""
	}
	defer procEvtClose.Call(handles[0])
	if ev, err := renderizar(handles[0], "", map[string]bool{}); err == nil {
		return ev.Em
	}
	return ""
}
