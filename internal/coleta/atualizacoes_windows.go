//go:build windows

package coleta

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows/registry"
)

// Windows Update pela API COM (Microsoft.Update.Session). Se a empresa usa WSUS, a busca reflete o
// que o WSUS aprovou. A busca pode levar minutos: o coletor tem tempo máximo maior.

const (
	catSeguranca  = "0FA1201D-4330-4FA8-8AE9-B877473B6441" // Security Updates
	catDefinicoes = "E0789628-CE08-4437-BE74-2495B842F43B" // Definition Updates (assinaturas: vêm pela coleta do Defender)
)

type Pendente struct {
	Titulo      string   `json:"titulo"`
	KBs         []string `json:"kbs,omitempty"`
	Severidade  string   `json:"severidade,omitempty"`
	Seguranca   bool     `json:"seguranca"`
	PublicadaEm string   `json:"publicadaEm,omitempty"`
	Baixada     bool     `json:"baixada"`
}

type Atualizacoes struct {
	Pendentes          []Pendente `json:"pendentes"`
	UltimaInstalacaoEm string     `json:"ultimaInstalacaoEm,omitempty"`
	WSUS               bool       `json:"wsus"`
}

func disp(v *ole.VARIANT, err error) (*ole.IDispatch, error) {
	if err != nil {
		return nil, err
	}
	d := v.ToIDispatch()
	if d == nil {
		return nil, fmt.Errorf("objeto COM vazio")
	}
	return d, nil
}

func prop(o *ole.IDispatch, nome string, args ...any) any {
	v, err := oleutil.GetProperty(o, nome, args...)
	if err != nil {
		return nil
	}
	defer v.Clear()
	return v.Value()
}

func colecao(o *ole.IDispatch, nome string, cada func(*ole.IDispatch)) {
	c, err := disp(oleutil.GetProperty(o, nome))
	if err != nil {
		return
	}
	defer c.Release()
	n, _ := prop(c, "Count").(int32)
	for i := int32(0); i < n; i++ {
		item, err := disp(oleutil.GetProperty(c, "Item", i))
		if err != nil {
			continue
		}
		cada(item)
		item.Release()
	}
}

func texto(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func atualizacoes(context.Context) (any, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		if oe, ok := err.(*ole.OleError); !ok || oe.Code() != 1 { // S_FALSE: já inicializado
			return nil, err
		}
	}
	defer ole.CoUninitialize()

	unk, err := oleutil.CreateObject("Microsoft.Update.Session")
	if err != nil {
		return nil, fmt.Errorf("Microsoft.Update.Session: %w", err)
	}
	defer unk.Release()
	sessao, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, err
	}
	defer sessao.Release()
	_, _ = oleutil.PutProperty(sessao, "ClientApplicationID", "NSControl Agente")
	busca, err := disp(oleutil.CallMethod(sessao, "CreateUpdateSearcher"))
	if err != nil {
		return nil, err
	}
	defer busca.Release()

	r := Atualizacoes{Pendentes: []Pendente{}}
	res, err := disp(oleutil.CallMethod(busca, "Search", "IsInstalled=0 and IsHidden=0 and Type='Software'"))
	if err != nil {
		return nil, fmt.Errorf("busca do Windows Update: %w", err)
	}
	colecao(res, "Updates", func(u *ole.IDispatch) {
		p := Pendente{Titulo: limitar(texto(prop(u, "Title")), 300), Severidade: texto(prop(u, "MsrcSeverity"))}
		if b, ok := prop(u, "IsDownloaded").(bool); ok {
			p.Baixada = b
		}
		if t, ok := prop(u, "LastDeploymentChangeTime").(time.Time); ok && !t.IsZero() {
			p.PublicadaEm = t.Format(time.RFC3339)
		}
		if kbs, err := disp(oleutil.GetProperty(u, "KBArticleIDs")); err == nil {
			n, _ := prop(kbs, "Count").(int32)
			for i := int32(0); i < n; i++ {
				if s := texto(prop(kbs, "Item", i)); s != "" {
					p.KBs = append(p.KBs, "KB"+s)
				}
			}
			kbs.Release()
		}
		definicao := false
		colecao(u, "Categories", func(c *ole.IDispatch) {
			switch strings.ToUpper(texto(prop(c, "CategoryID"))) {
			case catSeguranca:
				p.Seguranca = true
			case catDefinicoes:
				definicao = true
			}
		})
		if p.Severidade != "" {
			p.Seguranca = true
		}
		if definicao {
			p.Seguranca = false
		}
		r.Pendentes = append(r.Pendentes, p)
	})
	res.Release()

	// última instalação bem-sucedida no histórico (as 100 entradas mais recentes)
	var total int32
	if v, err := oleutil.CallMethod(busca, "GetTotalHistoryCount"); err == nil {
		total, _ = v.Value().(int32)
		v.Clear()
	}
	if total > 100 {
		total = 100
	}
	{
		if total > 0 {
			if hist, err := disp(oleutil.CallMethod(busca, "QueryHistory", int32(0), total)); err == nil {
				var ultima time.Time
				n, _ := prop(hist, "Count").(int32)
				for i := int32(0); i < n; i++ {
					h, err := disp(oleutil.GetProperty(hist, "Item", i))
					if err != nil {
						continue
					}
					op, _ := prop(h, "Operation").(int32)
					rc, _ := prop(h, "ResultCode").(int32)
					if t, ok := prop(h, "Date").(time.Time); ok && op == 1 && (rc == 2 || rc == 3) && t.After(ultima) {
						ultima = t
					}
					h.Release()
				}
				hist.Release()
				if !ultima.IsZero() {
					r.UltimaInstalacaoEm = ultima.Format(time.RFC3339)
				}
			}
		}
	}

	if v, ok := regNumero(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, "UseWUServer"); ok && v == 1 {
		_, r.WSUS = regTexto(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`, "WUServer")
	}
	return r, nil
}

const (
	catDrivers  = "EBFC1FC5-71A4-4F7B-9ACA-3B9A503104A0"
	catUpgrades = "3689BDC8-B205-4AF4-8D4A-A63924C5E9D5" // atualização de versão do Windows (feature update)
)

// InstalarAtualizacoesWindows baixa e instala as atualizações pendentes, menos drivers e troca de
// versão do Windows. Não reinicia a máquina: informa se o reinício é necessário.
func InstalarAtualizacoesWindows(context.Context) (bool, string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		if oe, ok := err.(*ole.OleError); !ok || oe.Code() != 1 {
			return false, err.Error()
		}
	}
	defer ole.CoUninitialize()

	unk, err := oleutil.CreateObject("Microsoft.Update.Session")
	if err != nil {
		return false, "Microsoft.Update.Session: " + err.Error()
	}
	defer unk.Release()
	sessao, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return false, err.Error()
	}
	defer sessao.Release()
	_, _ = oleutil.PutProperty(sessao, "ClientApplicationID", "NSControl Agente")

	busca, err := disp(oleutil.CallMethod(sessao, "CreateUpdateSearcher"))
	if err != nil {
		return false, err.Error()
	}
	defer busca.Release()
	res, err := disp(oleutil.CallMethod(busca, "Search", "IsInstalled=0 and IsHidden=0 and Type='Software'"))
	if err != nil {
		return false, "busca: " + erroCOM(err)
	}
	defer res.Release()

	colUnk, err := oleutil.CreateObject("Microsoft.Update.UpdateColl")
	if err != nil {
		return false, err.Error()
	}
	defer colUnk.Release()
	col, err := colUnk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return false, err.Error()
	}
	defer col.Release()

	var titulos []string
	colecao(res, "Updates", func(u *ole.IDispatch) {
		pular := false
		colecao(u, "Categories", func(c *ole.IDispatch) {
			switch strings.ToUpper(texto(prop(c, "CategoryID"))) {
			case catDrivers, catUpgrades:
				pular = true
			}
		})
		if pular {
			return
		}
		if aceito, _ := prop(u, "EulaAccepted").(bool); !aceito {
			_, _ = oleutil.CallMethod(u, "AcceptEula")
		}
		if _, err := oleutil.CallMethod(col, "Add", u); err == nil {
			titulos = append(titulos, limitar(texto(prop(u, "Title")), 120))
		}
	})
	if len(titulos) == 0 {
		return true, "nenhuma atualização para instalar"
	}

	baixador, err := disp(oleutil.CallMethod(sessao, "CreateUpdateDownloader"))
	if err != nil {
		return false, err.Error()
	}
	defer baixador.Release()
	// Updates é propriedade comum (put), não referência: com PutPropertyRef a lista ia vazia e o
	// Download falhava com "Exceção" (0.7.0 na DESKTOP-KDHEVP0)
	if _, err := oleutil.PutProperty(baixador, "Updates", col); err != nil {
		return false, "download: " + erroCOM(err)
	}
	if _, err := oleutil.CallMethod(baixador, "Download"); err != nil {
		return false, "download: " + erroCOM(err)
	}
	inst, err := disp(oleutil.CallMethod(sessao, "CreateUpdateInstaller"))
	if err != nil {
		return false, err.Error()
	}
	defer inst.Release()
	if _, err := oleutil.PutProperty(inst, "Updates", col); err != nil {
		return false, "instalação: " + erroCOM(err)
	}
	resultado, err := disp(oleutil.CallMethod(inst, "Install"))
	if err != nil {
		return false, "instalação: " + erroCOM(err)
	}
	defer resultado.Release()
	codigo, _ := prop(resultado, "ResultCode").(int32) // 2 = sucesso, 3 = sucesso com erros
	reinicio, _ := prop(resultado, "RebootRequired").(bool)
	ok := 0
	for i := range titulos {
		if r, err := disp(oleutil.CallMethod(resultado, "GetUpdateResult", int32(i))); err == nil {
			if rc, _ := prop(r, "ResultCode").(int32); rc == 2 || rc == 3 {
				ok++
			}
			r.Release()
		}
	}
	msg := fmt.Sprintf("%d de %d atualização(ões) instalada(s): %s", ok, len(titulos), strings.Join(titulos, "; "))
	if reinicio {
		msg += ". Reinício necessário para concluir."
	}
	return codigo == 2 || codigo == 3, limitar(msg, 3500)
}

// erroCOM: a mensagem do COM vem genérica ("Exceção."); o código WU_E_* (0x8024xxxx) é o que serve
func erroCOM(err error) string {
	if oe, ok := err.(*ole.OleError); ok {
		if ex, ok := oe.SubError().(ole.EXCEPINFO); ok && ex.SCODE() != 0 {
			return fmt.Sprintf("%s (0x%08X)", strings.TrimSpace(ex.String()), ex.SCODE())
		}
		return fmt.Sprintf("%s (0x%08X)", strings.TrimSpace(oe.Error()), uint32(oe.Code()))
	}
	return err.Error()
}
