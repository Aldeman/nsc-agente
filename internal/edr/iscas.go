package edr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Arquivos-isca contra ransomware: arquivos ocultos com cara de documento nas pastas dos usuários e
// na raiz dos discos de dados. Ninguém tem motivo para abrir; se mudarem ou sumirem, quase certamente
// é criptografia em andamento. Nomes e pastas vêm do Central (conteúdo assinado) — o código do agente
// é público e o atacante não pode saber quais arquivos pular.

// ConfigIscas: o que o Central manda
type ConfigIscas struct {
	// Pastas: relativas ao perfil de cada usuário (ex.: "Documents"); "<raizes>" = raiz de cada disco
	// fixo que não é o do sistema
	Pastas []string `json:"pastas"`
	Nomes  []string `json:"nomes"`
}

var reNomeIsca = regexp.MustCompile(`^[^\\/:*?"<>|\x00-\x1f]{1,80}\.[A-Za-z0-9]{2,5}$`)

func (c *ConfigIscas) Validar() error {
	if len(c.Pastas) == 0 || len(c.Pastas) > 10 || len(c.Nomes) == 0 || len(c.Nomes) > 6 {
		return fmt.Errorf("iscas: quantidade de pastas/nomes inválida")
	}
	for _, n := range c.Nomes {
		if !reNomeIsca.MatchString(n) || strings.Contains(n, "..") {
			return fmt.Errorf("iscas: nome inválido %q", n)
		}
	}
	for _, p := range c.Pastas {
		if p == "<raizes>" {
			continue
		}
		if p == "" || filepath.IsAbs(p) || strings.Contains(p, "..") || strings.ContainsAny(p, ":*?\"<>|") || strings.HasPrefix(p, `\`) {
			return fmt.Errorf("iscas: pasta inválida %q", p)
		}
	}
	return nil
}

// Isca plantada (guardada em iscas.json na pasta do agente)
type Isca struct {
	Caminho string    `json:"caminho"`
	Hash    string    `json:"hash"`
	Tamanho int64     `json:"tamanho"`
	Mod     time.Time `json:"mod"`
}

// Mudanca: o que aconteceu com uma isca
type Mudanca struct {
	Isca Isca
	Acao string // alterado | apagado | renomeado
	Novo string // nome novo (renomeado), se achado
}

func arquivoIscas(pasta string) string { return filepath.Join(pasta, "iscas.json") }

func CarregarIscas(pasta string) []Isca {
	b, err := os.ReadFile(arquivoIscas(pasta))
	if err != nil {
		return nil
	}
	var l []Isca
	_ = json.Unmarshal(b, &l)
	return l
}

func GuardarIscas(pasta string, l []Isca) error {
	b, _ := json.Marshal(l)
	tmp := arquivoIscas(pasta) + ".novo"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, arquivoIscas(pasta))
}

// conteudoIsca: texto com cara de planilha exportada (o ransomware não confere formato)
func conteudoIsca() []byte {
	var sb strings.Builder
	sb.WriteString("Data;Documento;Cliente;Valor;Situacao\r\n")
	nomes := []string{"Comercial Silva", "Distribuidora Norte", "Clinica Bem Estar", "Auto Pecas Sol", "Mercado Central", "Construtora Lima"}
	sit := []string{"Pago", "Em aberto", "Vencido", "Parcial"}
	n := 300 + rand.IntN(200)
	d := time.Now().AddDate(0, -6, 0)
	for i := 0; i < n; i++ {
		d = d.Add(time.Duration(rand.IntN(20)) * time.Hour)
		fmt.Fprintf(&sb, "%s;NF-%06d;%s;%d,%02d;%s\r\n", d.Format("02/01/2006"), 10000+rand.IntN(90000), nomes[rand.IntN(len(nomes))],
			100+rand.IntN(20000), rand.IntN(100), sit[rand.IntN(len(sit))])
	}
	return []byte(sb.String())
}

func hashArquivo(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 8<<20))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// trocáveis nos testes
var perfisFn, raizesFn = perfisUsuarios, raizesDados

// pastasAlvo: onde plantar (cada perfil × pasta relativa; raízes dos discos de dados). Fora do
// OneDrive e de outras pastas sincronizadas: o mesmo arquivo em duas máquinas daria alarme falso.
func pastasAlvo(c *ConfigIscas) []string {
	var r []string
	vistos := map[string]bool{}
	add := func(p string) {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return
		}
		if st, err := os.Stat(real); err != nil || !st.IsDir() {
			return
		}
		baixo := strings.ToLower(real)
		if strings.Contains(baixo, "onedrive") || strings.Contains(baixo, "dropbox") || strings.Contains(baixo, "google drive") || vistos[baixo] {
			return
		}
		vistos[baixo] = true
		r = append(r, real)
	}
	for _, perfil := range perfisFn() {
		for _, p := range c.Pastas {
			if p != "<raizes>" {
				add(filepath.Join(perfil, p))
			}
		}
	}
	for _, p := range c.Pastas {
		if p == "<raizes>" {
			for _, raiz := range raizesFn() {
				add(raiz)
			}
		}
	}
	sort.Strings(r)
	return r
}

// PlantarIscas garante as iscas nas pastas-alvo: mantém as que estão intactas e cria as que faltam.
// Iscas que não pertencem mais à configuração são apagadas.
func PlantarIscas(c *ConfigIscas, atuais []Isca) ([]Isca, []error) {
	porCaminho := map[string]Isca{}
	for _, i := range atuais {
		porCaminho[strings.ToLower(i.Caminho)] = i
	}
	var r []Isca
	var erros []error
	quer := map[string]bool{}
	for _, dir := range pastasAlvo(c) {
		for _, nome := range c.Nomes {
			p := filepath.Join(dir, nome)
			quer[strings.ToLower(p)] = true
			if i, ok := porCaminho[strings.ToLower(p)]; ok {
				if h, _, err := hashArquivo(p); err == nil && h == i.Hash {
					r = append(r, i)
					continue
				}
			}
			if _, err := os.Lstat(p); err == nil {
				continue // existe um arquivo que não é nosso com o mesmo nome: não mexe
			}
			b := conteudoIsca()
			if err := os.WriteFile(p, b, 0o644); err != nil {
				erros = append(erros, fmt.Errorf("isca %s: %w", p, err))
				continue
			}
			ocultar(p)
			st, err := os.Stat(p)
			if err != nil {
				continue
			}
			h, n, _ := hashArquivo(p)
			r = append(r, Isca{Caminho: p, Hash: h, Tamanho: n, Mod: st.ModTime()})
		}
	}
	for _, i := range atuais {
		if !quer[strings.ToLower(i.Caminho)] {
			removerIsca(i)
		}
	}
	return r, erros
}

// RemoverIscas apaga as iscas intactas (EDR desligado ou agente desinstalado)
func RemoverIscas(l []Isca) {
	for _, i := range l {
		removerIsca(i)
	}
}

func removerIsca(i Isca) {
	if h, _, err := hashArquivo(i.Caminho); err == nil && h == i.Hash {
		desocultar(i.Caminho)
		_ = os.Remove(i.Caminho)
	}
}

// ConferirIscas: rápido (tamanho e data) sempre; hash completo quando completo=true
func ConferirIscas(l []Isca, completo bool) []Mudanca {
	var r []Mudanca
	for _, i := range l {
		st, err := os.Stat(i.Caminho)
		if err != nil {
			m := Mudanca{Isca: i, Acao: "apagado"}
			if novo := renomeada(i.Caminho); novo != "" {
				m.Acao, m.Novo = "renomeado", novo
			}
			r = append(r, m)
			continue
		}
		if st.Size() != i.Tamanho || !st.ModTime().Equal(i.Mod) {
			r = append(r, Mudanca{Isca: i, Acao: "alterado"})
			continue
		}
		if completo {
			if h, _, err := hashArquivo(i.Caminho); err == nil && h != i.Hash {
				r = append(r, Mudanca{Isca: i, Acao: "alterado"})
			}
		}
	}
	return r
}

// renomeada: o ransomware costuma acrescentar uma extensão ("arquivo.xlsx.lockbit")
func renomeada(p string) string {
	l, _ := filepath.Glob(filepath.Join(filepath.Dir(p), globEscape(filepath.Base(p))+".*"))
	if len(l) > 0 {
		return filepath.Base(l[0])
	}
	return ""
}

func globEscape(s string) string {
	return strings.NewReplacer(`[`, `[[]`, `*`, `[*]`, `?`, `[?]`).Replace(s)
}

// AlertaIsca monta os dados do alerta (mesmo formato dos alertas das regras)
func AlertaIsca(m Mudanca) map[string]string {
	acao := map[string]string{"alterado": "foi alterado", "apagado": "foi apagado", "renomeado": "foi renomeado para " + m.Novo}[m.Acao]
	return map[string]string{
		"regra": "nsc-isca", "nivel": "critical", "canal": "isca", "tecnicas": "T1486",
		"titulo":    "Arquivo-isca mexido: possível ransomware",
		"descricao": "Um arquivo-isca oculto, que ninguém tem motivo para abrir, " + acao + ". É o comportamento de um ransomware criptografando os arquivos.",
		"TargetFilename": m.Isca.Caminho, "acao": m.Acao, "novoNome": m.Novo,
	}
}
