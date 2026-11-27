//go:build linux

package coleta

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// "Para onde foi a internet": classificação dos sites por finalidade — MESMA regra da v4
// (server/services/proxy-classify.ts): listas fixas para serviços conhecidos + categorias UT1 das
// listas que o próprio e2guardian usa (ficam no firewall, por isso a classificação é feita aqui).

func conjunto(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Fields(s) {
		m[x] = true
	}
	return m
}

var (
	clsWork        = conjunto(`nscontrol.com.br notion.com notion.so trello.com atlassian.com atlassian.net github.com githubusercontent.com office.com office365.com sharepoint.com office.net zoom.us slack.com securityscorecard.io securityscorecard.com infoblox.com microsoftonline.com outlook.com cloudflare.com zabbix.com anydesk.com teamviewer.com registro.br trellocdn.com atl-paas.net jira.com figma.com canva.com dropbox.com onedrive.com live.com udemy.com udemycdn.com wetransfer.com bitwarden.com dnschecker.org statuspage.io`)
	clsAi          = conjunto(`claude.ai anthropic.com openai.com chatgpt.com oaistatic.com oaiusercontent.com perplexity.ai deepseek.com gemini.google.com copilot.microsoft.com claudeusercontent.com`)
	clsComm        = conjunto(`whatsapp.com whatsapp.net skype.com teams.microsoft.com gmail.com telegram.org signal.org`)
	clsSocialExtra = conjunto(`twimg.com x.com twitter.com threads.net fbsbx.com linkedin.com licdn.com`)
	clsVideoExtra  = conjunto(`googlevideo.com ytimg.com youtube.com netflix.com nflxvideo.net spotify.com scdn.co twitch.tv globoplay.globo.com vimeo.com ttvnw.net jtvnw.net twitchcdn.net live-video.net betterttv.net kick.com`)
	clsAdsExtra    = conjunto(`googletagmanager.com google-analytics.com adtrafficquality.google id5-sync.com omnitagjs.com 2mdn.net doubleclick.net googleadservices.com scorecardresearch.com hotjar.com clarity.ms googlesyndication.com criteo.net criteo.com adnxs.com rubiconproject.com pubmatic.com smartadserver.com taboola.com outbrain.com amazon-adsystem.com permutive.com 4dex.io eskimi.com tribalfusion.com mediago.io 1rx.io casalemedia.com openx.net bidswitch.net adsrvr.org teads.tv chartbeat.net cxense.com rlcdn.com demdex.net everesttech.net agkn.com crwdcntrl.net lijit.com sharethrough.com yieldmo.com gumgum.com 3lift.com adsafeprotected.com moatads.com quantserve.com bluekai.com mathtag.com turn.com creativecdn.com dv.tech visx.net privacymanager.io mrf.io permutive.app smilewanted.com missena.io quantcount.com sparteo.com insurads.com seedtag.com a-mo.net sascdn.com krushmedia.com semasio.net admanmedia.com adroll.com pendo.io cloudflareinsights.com tinypass.com gist.build newsroom.bi dnacdn.net rtbhouse.com adform.net yahoo.com lkqd.net spotxchange.com springserve.com media.net 33across.com onetag-sys.com connectad.io richaudience.com e-planning.net adkernel.com betweendigital.com zemanta.com cookielaw.org retargetly.com px-cloud.net protechts.net`)
	clsSystem      = conjunto(`microsoft.com windows.com windowsupdate.com msftconnecttest.com msedge.net static.microsoft mozilla.com mozilla.net mozilla.org firefox-portal-detection.com gvt1.com gvt2.com googleapis.com gstatic.com digicert.com apple.com icloud.com akamaized.net akamai.net akamaihd.net msauth.net msftauth.net azureedge.net azure.com windows.net trafficmanager.net bing.com office.net aka.ms nvidia.com letsencrypt.org lencr.org ubuntu.com canonical.com skype.net msn.com.br sentry.io cloudfront.net fastly.net jsdelivr.net cdnjs.cloudflare.com gravatar.com wp.com unpkg.com googleusercontent.com ggpht.com google.com.br gvt3.com googledomains.com doubleverify.com fastly-edge.com nel.goog opera.com amazonaws.com googlezip.net ampproject.org ifconfig.me cloudflare-ech.com run.app ftstatic.com axur.com icanhazip.com libreoffice.org sfx.ms sysinternals.com bravesoftware.com adblockplus.org hcaptcha.com amazon.dev`)
	clsSearch      = conjunto(`google.com duckduckgo.com`)
	clsNews        = conjunto(`globo.com glbimg.com uol.com.br msn.com jsuol.com.br g.globo uol.com imguol.com imguol.com.br ttwstatic.com trrsf.com terra.com.br`)
	clsSuffix2     = conjunto(`com.br net.br org.br gov.br edu.br co.uk com.au co.jp com.ar com.mx co.za com.tr com.co co.in com.cn gov.uk ac.uk`)
)

// apostas que as listas de categorias ainda não têm (ex.: bets.io)
var clsGambling = conjunto(`bets.io bet365.com betano.com sportingbet.com blaze.com estrelabet.com pixbet.com novibet.com betnacional.com superbet.com kto.com stake.com betfair.com`)

// GrupoDaFinalidade: finalidade → grupo (cores iguais às da v4 no Central)
var GrupoDaFinalidade = map[string]string{
	"IA generativa": "IA generativa", "Publicidade & rastreamento": "Publicidade & rastreamento",
	"Comunicação (WhatsApp, e-mail)": "Comunicação", "Trabalho & produtividade": "Trabalho & produtividade",
	"Redes sociais": "Lazer", "Vídeo & música": "Lazer", "Apostas": "Lazer", "Jogos": "Lazer", "Compras": "Lazer",
	"Notícias": "Lazer", "Outros (lazer)": "Lazer", "Busca & conta Google": "Sistema & serviços",
	"Sistema, atualizações & CDNs": "Sistema & serviços", "Não classificado": "Não classificado",
}

// DominioRegistravel: "static.xx.fbcdn.net" → "fbcdn.net"; "loja.x.com.br" → "x.com.br"
func DominioRegistravel(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], ".") {
		h = h[:i]
	}
	p := strings.Split(h, ".")
	if len(p) == 4 && strings.Trim(h, "0123456789.") == "" {
		return h
	}
	if len(p) >= 3 && clsSuffix2[strings.Join(p[len(p)-2:], ".")] {
		return strings.Join(p[len(p)-3:], ".")
	}
	if len(p) >= 2 {
		return strings.Join(p[len(p)-2:], ".")
	}
	return h
}

func Finalidade(dom string, cats map[string]bool) string {
	tem := func(k ...string) bool {
		for _, x := range k {
			if cats[x] {
				return true
			}
		}
		return false
	}
	switch {
	case clsAi[dom] || tem("ai", "ia"):
		return "IA generativa"
	case clsAdsExtra[dom] || tem("ads", "publicite", "marketingware"):
		return "Publicidade & rastreamento"
	case clsComm[dom] || (tem("chat", "mail", "webmail") && !clsSystem[dom]):
		return "Comunicação (WhatsApp, e-mail)"
	case clsWork[dom]:
		return "Trabalho & produtividade"
	case clsSocialExtra[dom] || tem("social_networks"):
		return "Redes sociais"
	case clsVideoExtra[dom] || tem("audio-video", "radio"):
		return "Vídeo & música"
	case clsGambling[dom] || tem("gambling"):
		return "Apostas"
	case tem("games") && !clsSystem[dom]:
		return "Jogos"
	case tem("shopping"):
		return "Compras"
	case tem("press") || clsNews[dom]:
		return "Notícias"
	case clsSearch[dom]:
		return "Busca & conta Google"
	case clsSystem[dom] || tem("update"):
		return "Sistema, atualizações & CDNs"
	case tem("forums", "blog", "sports", "celebrity"):
		return "Outros (lazer)"
	}
	return "Não classificado"
}

var (
	cacheCats   = map[string]map[string]bool{}
	cacheCatsMu sync.Mutex
)

// categoriasDe: categorias UT1 de cada domínio (um grep só, como a v4); guarda em memória
func categoriasDe(ctx context.Context, doms []string) map[string]map[string]bool {
	cacheCatsMu.Lock()
	defer cacheCatsMu.Unlock()
	var faltam []string
	for _, d := range doms {
		if _, ok := cacheCats[d]; !ok {
			faltam = append(faltam, d)
		}
	}
	if len(faltam) > 0 {
		var arqs []string
		if p, err := planoFirewall(); err == nil && p.Categorias != "" {
			arqs, _ = filepath.Glob(filepath.Join(p.Categorias, "*", "domains"))
		}
		if len(arqs) > 0 {
			cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			cmd := exec.CommandContext(cctx, "grep", append([]string{"-HxF", "-f", "-"}, arqs...)...)
			cmd.Stdin = strings.NewReader(strings.Join(faltam, "\n") + "\n")
			out, _ := cmd.Output()
			cancel()
			for _, l := range bytes.Split(out, []byte("\n")) {
				s := string(l)
				i := strings.Index(s, "/domains:")
				if i < 0 {
					continue
				}
				cat := filepath.Base(s[:i])
				d := s[i+9:]
				if cacheCats[d] == nil {
					cacheCats[d] = map[string]bool{}
				}
				cacheCats[d][cat] = true
			}
		}
		for _, d := range faltam {
			if cacheCats[d] == nil {
				cacheCats[d] = map[string]bool{}
			}
		}
		if len(cacheCats) > 50000 {
			cacheCats = map[string]map[string]bool{}
		}
	}
	r := map[string]map[string]bool{}
	for _, d := range doms {
		r[d] = cacheCats[d]
	}
	return r
}
