//go:build windows

package remoto

import (
	"errors"
	"fmt"
	"image"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")

	pGetDC                         = user32.NewProc("GetDC")
	pReleaseDC                     = user32.NewProc("ReleaseDC")
	pGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	pOpenInputDesktop              = user32.NewProc("OpenInputDesktop")
	pSetThreadDesktop              = user32.NewProc("SetThreadDesktop")
	pCloseDesktop                  = user32.NewProc("CloseDesktop")
	pSendInput                     = user32.NewProc("SendInput")
	pGetUserObjectInformationW     = user32.NewProc("GetUserObjectInformationW")
	pMessageBoxW                   = user32.NewProc("MessageBoxW")
	pMessageBoxTimeoutW            = user32.NewProc("MessageBoxTimeoutW")
	pSetProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	pSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	pCreateCompatibleDC            = gdi32.NewProc("CreateCompatibleDC")
	pCreateDIBSection              = gdi32.NewProc("CreateDIBSection")
	pSelectObject                  = gdi32.NewProc("SelectObject")
	pBitBlt                        = gdi32.NewProc("BitBlt")
	pDeleteObject                  = gdi32.NewProc("DeleteObject")
	pDeleteDC                      = gdi32.NewProc("DeleteDC")
	pGdiFlush                      = gdi32.NewProc("GdiFlush")
	pWTSQuerySessionInformationW   = wtsapi32.NewProc("WTSQuerySessionInformationW")
	pWTSFreeMemory                 = wtsapi32.NewProc("WTSFreeMemory")
)

const (
	smXVirtual, smYVirtual, smCXVirtual, smCYVirtual = 76, 77, 78, 79
	srccopy                                          = 0x00CC0020
	desktopTodos                                     = 0x01FF // DESKTOP_* (leitura, escrita, hooks, troca)
)

func metrica(i int) int {
	r, _, _ := pGetSystemMetrics.Call(uintptr(i))
	return int(int32(r))
}

// areaVirtual: retângulo de todos os monitores
func areaVirtual() (x, y, l, a int) {
	return metrica(smXVirtual), metrica(smYVirtual), metrica(smCXVirtual), metrica(smCYVirtual)
}

// naAreaAtiva põe a thread (travada) na área de trabalho que está recebendo a entrada: a normal, a do
// UAC ou a tela de bloqueio. Só funciona porque o auxiliar roda como SISTEMA na sessão do usuário.
type areaAtiva struct{ atual uintptr }

func (d *areaAtiva) trocar() {
	h, _, _ := pOpenInputDesktop.Call(0, 0, desktopTodos)
	if h == 0 {
		return
	}
	if r, _, _ := pSetThreadDesktop.Call(h); r == 0 {
		pCloseDesktop.Call(h)
		return
	}
	if d.atual != 0 {
		pCloseDesktop.Call(d.atual)
	}
	d.atual = h
}

// ── tela (GDI) ──────────────────────────────────────────────────────────────────────────────────

type bitmapInfo struct {
	tamanho               uint32
	largura, altura       int32
	planos, bits          uint16
	compressao, tamImagem uint32
	xPorMetro, yPorMetro  int32
	coresUsadas, coresImp uint32
	cores                 [1]uint32
}

// TelaGDI: captura por BitBlt (funciona em qualquer Windows; quem chama trava a thread)
type TelaGDI struct{ area areaAtiva }

func (t *TelaGDI) Capturar() (*image.RGBA, error) {
	t.area.trocar()
	x, y, l, a := areaVirtual()
	if l <= 0 || a <= 0 {
		return nil, errors.New("tela sem tamanho")
	}
	hdc, _, _ := pGetDC.Call(0)
	if hdc == 0 {
		return nil, errors.New("GetDC falhou")
	}
	defer pReleaseDC.Call(0, hdc)
	mem, _, _ := pCreateCompatibleDC.Call(hdc)
	if mem == 0 {
		return nil, errors.New("CreateCompatibleDC falhou")
	}
	defer pDeleteDC.Call(mem)
	bi := bitmapInfo{tamanho: 40, largura: int32(l), altura: -int32(a), planos: 1, bits: 32}
	var bits unsafe.Pointer
	bmp, _, _ := pCreateDIBSection.Call(hdc, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		return nil, errors.New("CreateDIBSection falhou")
	}
	defer pDeleteObject.Call(bmp)
	velho, _, _ := pSelectObject.Call(mem, bmp)
	r, _, err := pBitBlt.Call(mem, 0, 0, uintptr(l), uintptr(a), hdc, uintptr(int32(x)), uintptr(int32(y)), srccopy)
	pGdiFlush.Call()
	pSelectObject.Call(mem, velho)
	if r == 0 {
		return nil, fmt.Errorf("BitBlt: %v", err)
	}
	src := unsafe.Slice((*byte)(bits), l*a*4)
	img := image.NewRGBA(image.Rect(0, 0, l, a))
	p := img.Pix
	for i := 0; i < len(src); i += 4 { // BGRA → RGBA
		p[i], p[i+1], p[i+2], p[i+3] = src[i+2], src[i+1], src[i], 255
	}
	return img, nil
}

// ── mouse e teclado (SendInput) ─────────────────────────────────────────────────────────────────

type entradaMouse struct {
	tipo   uint32
	_      uint32
	dx, dy int32
	dados  uint32
	flags  uint32
	tempo  uint32
	_      uint32
	extra  uintptr
}

type entradaTeclado struct {
	tipo  uint32
	_     uint32
	vk    uint16
	scan  uint16
	flags uint32
	tempo uint32
	_     uint32
	extra uintptr
	_     [8]byte
}

const (
	mouseMove, mouseAbs, mouseVirtual, mouseRoda = 0x0001, 0x8000, 0x4000, 0x0800
	teclaEstendida, teclaSolta, teclaScan        = 0x0001, 0x0002, 0x0008
	teclaUnicode                                 = 0x0004
)

var botoes = [3][2]uint32{{0x0002, 0x0004}, {0x0020, 0x0040}, {0x0008, 0x0010}} // esquerdo, meio, direito (desce, sobe)

// EntradaWin aplica tudo numa thread travada na área de trabalho ativa (fila: a ordem é mantida)
type EntradaWin struct{ fila chan func() }

func NovaEntrada() *EntradaWin {
	e := &EntradaWin{fila: make(chan func(), 256)}
	go func() {
		runtime.LockOSThread()
		var area areaAtiva
		for f := range e.fila {
			area.trocar()
			f()
		}
	}()
	return e
}

func enviarMouse(m entradaMouse) {
	m.tipo = 0
	pSendInput.Call(1, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m))
}

func (e *EntradaWin) por(f func()) {
	select {
	case e.fila <- f:
	default: // fila cheia (rede travou): descarta movimento, nunca trava a leitura
	}
}

func (e *EntradaWin) Mover(x, y int) {
	e.por(func() {
		_, _, l, a := areaVirtual()
		if l < 2 || a < 2 {
			return
		}
		enviarMouse(entradaMouse{dx: int32(x * 65535 / (l - 1)), dy: int32(y * 65535 / (a - 1)), flags: mouseMove | mouseAbs | mouseVirtual})
	})
}

func (e *EntradaWin) Botao(b int, desce bool) {
	e.por(func() {
		i := 1
		if desce {
			i = 0
		}
		enviarMouse(entradaMouse{flags: botoes[b][i]})
	})
}

func (e *EntradaWin) Roda(d int) {
	e.por(func() { enviarMouse(entradaMouse{dados: uint32(int32(-d)), flags: mouseRoda}) })
}

// Tecla: pelo código físico (scancode), para o layout da estação (ABNT2, US…) valer
func (e *EntradaWin) Tecla(codigo string, desce bool) {
	sc, ok := scancodes[codigo]
	if !ok {
		return
	}
	e.por(func() {
		k := entradaTeclado{tipo: 1, scan: sc & 0xFF, flags: teclaScan}
		if sc&0xE000 == 0xE000 {
			k.flags |= teclaEstendida
		}
		if !desce {
			k.flags |= teclaSolta
		}
		pSendInput.Call(1, uintptr(unsafe.Pointer(&k)), unsafe.Sizeof(k))
	})
}

// Texto: digita caractere por caractere em Unicode (não depende do layout); quebra de linha = Enter
func (e *EntradaWin) Texto(s string) {
	e.por(func() {
		for _, u := range windows.StringToUTF16(s) {
			if u == 0 {
				break
			}
			if u == '\r' {
				continue
			}
			if u == '\n' {
				for _, f := range []uint32{teclaScan, teclaScan | teclaSolta} {
					k := entradaTeclado{tipo: 1, scan: 0x1C, flags: f}
					pSendInput.Call(1, uintptr(unsafe.Pointer(&k)), unsafe.Sizeof(k))
				}
				continue
			}
			for _, f := range []uint32{teclaUnicode, teclaUnicode | teclaSolta} {
				k := entradaTeclado{tipo: 1, scan: u, flags: f}
				pSendInput.Call(1, uintptr(unsafe.Pointer(&k)), unsafe.Sizeof(k))
			}
		}
	})
}

// TelaBloqueada: a área de trabalho que recebe a entrada não é a do usuário (tela de bloqueio, UAC)
func TelaBloqueada() bool {
	h, _, _ := pOpenInputDesktop.Call(0, 0, 0x0001) // DESKTOP_READOBJECTS
	if h == 0 {
		return true // sem acesso à área ativa: é a do sistema (bloqueio)
	}
	defer pCloseDesktop.Call(h)
	var nome [64]uint16
	var n uint32
	if r, _, _ := pGetUserObjectInformationW.Call(h, 2, uintptr(unsafe.Pointer(&nome[0])), uintptr(len(nome)*2), uintptr(unsafe.Pointer(&n))); r == 0 {
		return false
	}
	return !strings.EqualFold(windows.UTF16ToString(nome[:]), "Default")
}

// ── janelas para o usuário da estação ───────────────────────────────────────────────────────────

const (
	mbOK, mbSimNao               = 0x0, 0x4
	mbIconeInfo, mbIconePergunta = 0x40, 0x20
	mbSegundoPadrao              = 0x100
	mbPorCima, mbFrente          = 0x40000, 0x10000
	idSim                        = 6
)

func u16(s string) uintptr { p, _ := windows.UTF16PtrFromString(s); return uintptr(unsafe.Pointer(p)) }

// Perguntar: Sim/Não com tempo limite (sem resposta = não)
func Perguntar(titulo, texto string, ms uint32) bool {
	r, _, _ := pMessageBoxTimeoutW.Call(0, u16(texto), u16(titulo), mbSimNao|mbIconePergunta|mbSegundoPadrao|mbPorCima|mbFrente, 0, uintptr(ms))
	return r == idSim
}

// UsuarioDaSessao: DOMÍNIO\usuário logado na sessão deste processo ("" = ninguém, tela de logon)
func UsuarioDaSessao() string {
	ler := func(classe uintptr) string {
		var buf *uint16
		var n uint32
		r, _, _ := pWTSQuerySessionInformationW.Call(0, 0xFFFFFFFF, classe, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
		if r == 0 || buf == nil {
			return ""
		}
		defer pWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
		return windows.UTF16PtrToString(buf)
	}
	u := ler(5) // WTSUserName
	if u == "" {
		return ""
	}
	if d := ler(7); d != "" { // WTSDomainName
		return d + `\` + u
	}
	return u
}

// CiênciaDPI: sem isso o Windows entrega a tela "escalada" e o clique cai no lugar errado
func CienteDPI() {
	if pSetProcessDpiAwarenessContext.Find() == nil {
		if r, _, _ := pSetProcessDpiAwarenessContext.Call(^uintptr(3)); r != 0 { // PER_MONITOR_AWARE_V2 (-4)
			return
		}
	}
	pSetProcessDPIAware.Call()
}

// ── abrir o auxiliar na sessão do usuário (chamado pelo serviço, que roda como SISTEMA) ─────────

func Lancar(exe, pasta, sessao, tecnico string) error {
	sid := windows.WTSGetActiveConsoleSessionId()
	if sid == 0xFFFFFFFF {
		return errors.New("nenhuma sessão de console ativa")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &tok); err != nil {
		return fmt.Errorf("token do serviço: %w", err)
	}
	defer tok.Close()
	var dup windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		return fmt.Errorf("duplicar token: %w", err)
	}
	defer dup.Close()
	if err := windows.SetTokenInformation(dup, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4); err != nil {
		return fmt.Errorf("token na sessão %d: %w", sid, err)
	}
	linha, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe, "remoto", "--dados", pasta, sessao, tecnico}))
	if err != nil {
		return err
	}
	si := windows.StartupInfo{Desktop: windows.StringToUTF16Ptr(`winsta0\default`)}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	const semJanela, unicode = 0x08000000, 0x00000400
	if err := windows.CreateProcessAsUser(dup, nil, linha, nil, nil, false, semJanela|unicode, nil, nil, &si, &pi); err != nil {
		return fmt.Errorf("abrir o auxiliar: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}
