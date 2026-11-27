//go:build linux

package coleta

import "testing"

func TestFinalidade(t *testing.T) {
	for host, dom := range map[string]string{"static.xx.fbcdn.net": "fbcdn.net", "loja.magazine.com.br": "magazine.com.br", "www.google.com": "google.com", "10.0.0.1": "10.0.0.1"} {
		if g := DominioRegistravel(host); g != dom {
			t.Errorf("%s → %s, esperava %s", host, g, dom)
		}
	}
	casos := map[string]string{
		"whatsapp.net": "Comunicação (WhatsApp, e-mail)", "youtube.com": "Vídeo & música", "chatgpt.com": "IA generativa",
		"doubleclick.net": "Publicidade & rastreamento", "windowsupdate.com": "Sistema, atualizações & CDNs", "anydesk.com": "Trabalho & produtividade",
		"google.com": "Busca & conta Google", "qualquercoisa.com": "Não classificado",
		"ttvnw.net": "Vídeo & música", "bets.io": "Apostas", "licdn.com": "Redes sociais", "udemy.com": "Trabalho & produtividade",
		"cookielaw.org": "Publicidade & rastreamento", "sfx.ms": "Sistema, atualizações & CDNs",
	}
	for d, f := range casos {
		if g := Finalidade(d, nil); g != f {
			t.Errorf("%s → %s, esperava %s", d, g, f)
		}
	}
	if Finalidade("bet365.com", map[string]bool{"gambling": true}) != "Apostas" || Finalidade("instagram.com", map[string]bool{"social_networks": true}) != "Redes sociais" {
		t.Error("categorias UT1")
	}
}
