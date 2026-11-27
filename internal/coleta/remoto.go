package coleta

import (
	"path/filepath"
	"strings"
)

var assinaturasRemoto = []struct{ nome, trecho string }{
	{"AnyDesk", "anydesk"}, {"TeamViewer", "teamviewer"}, {"RustDesk", "rustdesk"},
	{"Remote Utilities", "rutserv"}, {"Remote Utilities", "rfusclient"}, {"Supremo", "supremo"},
	{"Ammyy Admin", "ammyy"}, {"Ammyy Admin", "aa_v3"}, {"Splashtop", "srserver"}, {"Splashtop", "splashtop"},
	{"Chrome Remote Desktop", "remoting_host"}, {"UltraVNC", "winvnc"}, {"TightVNC", "tvnserver"},
	{"RealVNC", "vncserver"}, {"LogMeIn", "logmein"}, {"DameWare", "dwrcs"}, {"ScreenConnect", "screenconnect"},
}

func ehRemoto(nomeArquivo string) string {
	n := strings.ToLower(filepath.Base(nomeArquivo))
	for _, a := range assinaturasRemoto {
		if strings.Contains(n, a.trecho) {
			return a.nome
		}
	}
	return ""
}

// executavelDe tira o executável de um ImagePath: `"C:\Program Files\X\x.exe" --service` ou `C:\x\y.exe -k`
func executavelDe(img string) string {
	img = strings.TrimSpace(img)
	if strings.HasPrefix(img, `"`) {
		if i := strings.Index(img[1:], `"`); i >= 0 {
			return img[1 : i+1]
		}
		return strings.Trim(img, `"`)
	}
	if i := strings.Index(strings.ToLower(img), ".exe"); i >= 0 {
		return img[:i+4]
	}
	return img
}
