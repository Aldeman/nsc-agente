//go:build windows

package coleta

import (
	"encoding/xml"
	"errors"
	"fmt"
	"syscall"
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
