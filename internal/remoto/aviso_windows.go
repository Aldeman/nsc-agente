//go:build windows

package remoto

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Janela "acesso remoto em andamento": pequena, no canto inferior direito, por cima das outras e
// minimizável. O botão diz o que faz ("Encerrar acesso") e o X pergunta antes de encerrar — fechar
// por engano não derruba o técnico, e minimizar não encerra nada.

var (
	pRegisterClassExW     = user32.NewProc("RegisterClassExW")
	pCreateWindowExW      = user32.NewProc("CreateWindowExW")
	pDefWindowProcW       = user32.NewProc("DefWindowProcW")
	pDestroyWindow        = user32.NewProc("DestroyWindow")
	pShowWindow           = user32.NewProc("ShowWindow")
	pGetMessageW          = user32.NewProc("GetMessageW")
	pTranslateMessage     = user32.NewProc("TranslateMessage")
	pDispatchMessageW     = user32.NewProc("DispatchMessageW")
	pPostQuitMessage      = user32.NewProc("PostQuitMessage")
	pSendMessageW         = user32.NewProc("SendMessageW")
	pLoadIconW            = user32.NewProc("LoadIconW")
	pLoadCursorW          = user32.NewProc("LoadCursorW")
	pSystemParametersInfo = user32.NewProc("SystemParametersInfoW")
	pGetDpiForSystem      = user32.NewProc("GetDpiForSystem")
	pCreateFontW          = gdi32.NewProc("CreateFontW")
	pDrawTextW            = user32.NewProc("DrawTextW")
	pAdjustWindowRectEx   = user32.NewProc("AdjustWindowRectEx")
	pGetModuleHandleW     = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
)

const (
	wmDestroy, wmClose, wmSetFont, wmCommand = 0x0002, 0x0010, 0x0030, 0x0111
	wsCaption, wsSysMenu, wsMinimizeBox      = 0x00C00000, 0x00080000, 0x00020000
	wsChild, wsVisible, wsTabStop            = 0x40000000, 0x10000000, 0x00010000
	wsExTopmost, wsExAppWindow               = 0x00000008, 0x00040000
	idBotaoEncerrar                          = 1
	mbIconeAlerta                            = 0x30
)

type classeJanela struct {
	tamanho, estilo                 uint32
	proc                            uintptr
	extraClasse, extraJanela        int32
	instancia, icone, cursor, fundo uintptr
	menu, nome                      *uint16
	iconeP                          uintptr
}

type mensagem struct {
	hwnd           uintptr
	msg            uint32
	wparam, lparam uintptr
	tempo          uint32
	x, y           int32
	privado        uint32
}

// um aviso por processo (o auxiliar atende uma sessão só)
var aviso struct {
	encerrar func()
}

func procAviso(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCommand:
		if wparam&0xFFFF != idBotaoEncerrar {
			break
		}
		fallthrough
	case wmClose:
		r, _, _ := pMessageBoxW.Call(hwnd,
			u16("Encerrar o acesso remoto agora?\n\nO técnico deixa de ver e de controlar este computador."),
			u16("NSControl – Acesso remoto"), mbSimNao|mbIconeAlerta|mbSegundoPadrao|mbPorCima)
		if r == idSim {
			if aviso.encerrar != nil {
				aviso.encerrar()
			}
			pDestroyWindow.Call(hwnd)
		}
		return 0 // o X sozinho não encerra
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}

// Avisar mostra a janela de "acesso em andamento" e só volta quando o usuário confirma o
// encerramento (encerrar é chamado antes). Se o processo acabar antes (o técnico encerrou), a
// janela some junto.
func Avisar(titulo, texto string, encerrar func()) {
	runtime.LockOSThread()
	aviso.encerrar = encerrar
	dpi := uintptr(96)
	if pGetDpiForSystem.Find() == nil {
		if d, _, _ := pGetDpiForSystem.Call(); d > 0 {
			dpi = d
		}
	}
	px := func(v int) uintptr { return uintptr(v) * dpi / 96 }

	nome, _ := windows.UTF16PtrFromString("NSControlAcessoRemoto")
	icone, _, _ := pLoadIconW.Call(0, 32516)    // IDI_INFORMATION
	cursor, _, _ := pLoadCursorW.Call(0, 32512) // IDC_ARROW
	inst, _, _ := pGetModuleHandleW.Call(0)
	cl := classeJanela{instancia: inst, proc: windows.NewCallback(procAviso), icone: icone, cursor: cursor, fundo: 16 /* COLOR_BTNFACE+1 */, nome: nome, iconeP: icone}
	cl.tamanho = uint32(unsafe.Sizeof(cl))
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&cl)))

	// tamanho pelo texto: mede com a fonte de verdade (DPI e escala do Windows), nada fica cortado
	fonte, _, _ := pCreateFontW.Call(uintptr(uint32(-int32(px(15)))), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, u16("Segoe UI"))
	margem, largura := int32(px(16)), int32(px(400))
	type retangulo struct{ esq, topo, dir, base int32 }
	medida := retangulo{dir: largura - 2*margem}
	if dc, _, _ := pGetDC.Call(0); dc != 0 {
		antiga, _, _ := pSelectObject.Call(dc, fonte)
		pDrawTextW.Call(dc, u16(texto), ^uintptr(0), uintptr(unsafe.Pointer(&medida)), 0x0410 /* DT_CALCRECT|DT_WORDBREAK */)
		pSelectObject.Call(dc, antiga)
		pReleaseDC.Call(0, dc)
	}
	altTexto := max(medida.base, int32(px(60)))
	botaoL, botaoA := int32(px(150)), int32(px(32))
	cliente := retangulo{dir: largura, base: margem + altTexto + margem + botaoA + int32(px(14))}
	estilo, estiloEx := uintptr(wsCaption|wsSysMenu|wsMinimizeBox), uintptr(wsExTopmost|wsExAppWindow)
	fora := cliente
	pAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&fora)), estilo, 0, estiloEx)
	l, a := fora.dir-fora.esq, fora.base-fora.topo

	// canto inferior direito da área útil (acima da barra de tarefas)
	var area retangulo
	pSystemParametersInfo.Call(0x0030 /* SPI_GETWORKAREA */, 0, uintptr(unsafe.Pointer(&area)), 0)
	x, y := area.dir-l-int32(px(12)), area.base-a-int32(px(12))

	hwnd, _, _ := pCreateWindowExW.Call(estiloEx, uintptr(unsafe.Pointer(nome)), u16(titulo), estilo,
		uintptr(x), uintptr(y), uintptr(l), uintptr(a), 0, 0, inst, 0)
	if hwnd == 0 {
		select {} // sem janela, o técnico ainda encerra pelo navegador
	}
	filho := func(classe, texto string, estilo uintptr, x, y, l, a int32, id uintptr) {
		h, _, _ := pCreateWindowExW.Call(0, u16(classe), u16(texto), wsChild|wsVisible|estilo,
			uintptr(x), uintptr(y), uintptr(l), uintptr(a), hwnd, id, inst, 0)
		pSendMessageW.Call(h, wmSetFont, fonte, 1)
	}
	filho("STATIC", texto, 0, margem, margem, largura-2*margem, altTexto, 0)
	filho("BUTTON", "Encerrar acesso", wsTabStop, largura-margem-botaoL, margem+altTexto+margem, botaoL, botaoA, idBotaoEncerrar)
	pShowWindow.Call(hwnd, 4) // SW_SHOWNOACTIVATE: não rouba o teclado do que o técnico está usando

	var m mensagem
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
