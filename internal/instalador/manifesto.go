package instalador

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type chaves struct {
	Silent             string `yaml:"Silent"`
	SilentWithProgress string `yaml:"SilentWithProgress"`
	Custom             string `yaml:"Custom"`
}

type instaladorYAML struct {
	Architecture          string  `yaml:"Architecture"`
	InstallerType         string  `yaml:"InstallerType"`
	Scope                 string  `yaml:"Scope"`
	InstallerLocale       string  `yaml:"InstallerLocale"`
	InstallerURL          string  `yaml:"InstallerUrl"`
	InstallerSha256       string  `yaml:"InstallerSha256"`
	InstallerSwitches     *chaves `yaml:"InstallerSwitches"`
	InstallerSuccessCodes []int   `yaml:"InstallerSuccessCodes"`
}

type manifestoYAML struct {
	PackageIdentifier     string           `yaml:"PackageIdentifier"`
	PackageVersion        string           `yaml:"PackageVersion"`
	InstallerType         string           `yaml:"InstallerType"`
	Scope                 string           `yaml:"Scope"`
	InstallerSwitches     *chaves          `yaml:"InstallerSwitches"`
	InstallerSuccessCodes []int            `yaml:"InstallerSuccessCodes"`
	Installers            []instaladorYAML `yaml:"Installers"`
}

// Escolhido: o instalador e como rodá-lo em silêncio.
type Escolhido struct {
	URL     string
	SHA256  string
	Tipo    string
	Args    []string // depois do arquivo (msi: depois de "/i arquivo")
	Sucesso map[int]bool
	Versao  string
}

var reHash = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)

// Escolher lê o manifesto do winget e escolhe o instalador 64 bits (ou neutro) para a máquina toda.
func Escolher(dados []byte, idEsperado string) (*Escolhido, error) {
	var m manifestoYAML
	if err := yaml.Unmarshal(dados, &m); err != nil {
		return nil, fmt.Errorf("manifesto ilegível: %w", err)
	}
	if !strings.EqualFold(m.PackageIdentifier, idEsperado) {
		return nil, fmt.Errorf("manifesto de outro pacote (%s)", m.PackageIdentifier)
	}
	var melhor *instaladorYAML
	pontos := -1
	for i := range m.Installers {
		x := m.Installers[i]
		tipo := strings.ToLower(primeiro(x.InstallerType, m.InstallerType))
		escopo := strings.ToLower(primeiro(x.Scope, m.Scope))
		arq := strings.ToLower(x.Architecture)
		if (arq != "x64" && arq != "neutral") || escopo == "user" || !tipoSuportado(tipo, sw(x, m)) {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(x.InstallerURL), "https://") || !reHash.MatchString(x.InstallerSha256) {
			continue
		}
		p := 0
		if arq == "x64" {
			p += 4
		}
		if tipo == "msi" || tipo == "wix" {
			p += 2
		}
		if x.InstallerLocale == "" || strings.EqualFold(x.InstallerLocale, "pt-BR") || strings.EqualFold(x.InstallerLocale, "en-US") {
			p++
		}
		if p > pontos {
			melhor, pontos = &m.Installers[i], p
		}
	}
	if melhor == nil {
		return nil, fmt.Errorf("nenhum instalador 64 bits para a máquina com instalação silenciosa no manifesto")
	}
	tipo := strings.ToLower(primeiro(melhor.InstallerType, m.InstallerType))
	e := &Escolhido{URL: melhor.InstallerURL, SHA256: strings.ToLower(melhor.InstallerSha256), Tipo: tipo, Versao: m.PackageVersion,
		Sucesso: map[int]bool{0: true, 3010: true, 1641: true}}
	for _, c := range append(m.InstallerSuccessCodes, melhor.InstallerSuccessCodes...) {
		e.Sucesso[c] = true
	}
	e.Args = argumentos(tipo, sw(*melhor, m))
	return e, nil
}

func primeiro(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func sw(x instaladorYAML, m manifestoYAML) chaves {
	c := chaves{}
	for _, s := range []*chaves{m.InstallerSwitches, x.InstallerSwitches} {
		if s == nil {
			continue
		}
		if s.Silent != "" {
			c.Silent = s.Silent
		}
		if s.SilentWithProgress != "" {
			c.SilentWithProgress = s.SilentWithProgress
		}
		if s.Custom != "" {
			c.Custom = s.Custom
		}
	}
	return c
}

func tipoSuportado(tipo string, c chaves) bool {
	switch tipo {
	case "msi", "wix", "burn", "nullsoft", "inno":
		return true
	case "exe":
		return c.Silent != "" // exe genérico só com parâmetro silencioso declarado
	}
	return false // msix, appx, zip, portable…
}

// argumentos silenciosos: o do manifesto quando declarado; senão o padrão de cada tipo
func argumentos(tipo string, c chaves) []string {
	padrao := map[string]string{
		"msi": "/qn /norestart", "wix": "/qn /norestart", "burn": "/quiet /norestart",
		"nullsoft": "/S", "inno": "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-",
	}[tipo]
	s := padrao
	if c.Silent != "" && tipo != "msi" && tipo != "wix" {
		s = c.Silent
	}
	return strings.Fields(strings.TrimSpace(s + " " + c.Custom))
}
