package edr

import (
	"crypto/sha256"
	"encoding/binary"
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
	"unicode/utf16"
)

// Arquivos-isca contra ransomware: arquivos ocultos (e de sistema, no Windows) com cara de documento nas pastas dos usuários e
// na raiz dos discos de dados. Ninguém tem motivo para abrir; se mudarem ou sumirem, quase certamente
// é criptografia em andamento. Nomes e pastas vêm do Central (conteúdo assinado) — o código do agente
// é público e o atacante não pode saber quais arquivos pular.

// ConfigIscas: o que o Central manda
type ConfigIscas struct {
	// Pastas: relativas ao perfil de cada usuário (ex.: "Documents"); "<raizes>" = raiz de cada disco
	// fixo que não é o do sistema
	Pastas []string `json:"pastas"`
	// Nomes: formato antigo, os mesmos nomes em toda máquina (agentes até 0.22). Com Modelos, fica de lado.
	Nomes []string `json:"nomes"`
	// Modelos: nomes sorteados por máquina e por pasta, com cara de arquivo gerado (scanner, exportação).
	// {data}=AAAAMMDD, {hora}=HHMMSS, {hhmm}=HHMM, {n3}…{n6}=número com zeros. Um nome descoberto numa
	// máquina não entrega as outras.
	Modelos  []string `json:"modelos,omitempty"`
	PorPasta int      `json:"porPasta,omitempty"` // iscas por pasta (padrão 2)
}

var reNomeIsca = regexp.MustCompile(`^[^\\/:*?"<>|\x00-\x1f]{1,80}\.[A-Za-z0-9]{2,5}$`)
var reMarcaIsca = regexp.MustCompile(`\{(data|hora|hhmm|n[3-6])\}`)

func (c *ConfigIscas) Validar() error {
	if len(c.Pastas) == 0 || len(c.Pastas) > 10 {
		return fmt.Errorf("iscas: quantidade de pastas inválida")
	}
	if len(c.Modelos) > 0 {
		if len(c.Modelos) > 12 || c.PorPasta < 0 || c.PorPasta > 4 {
			return fmt.Errorf("iscas: quantidade de modelos inválida")
		}
		for _, m := range c.Modelos {
			if n := expandir(m, time.Now()); !reNomeIsca.MatchString(n) || strings.Contains(n, "..") || strings.ContainsAny(m, ";&") {
				return fmt.Errorf("iscas: modelo inválido %q", m)
			}
		}
	} else if len(c.Nomes) == 0 || len(c.Nomes) > 6 {
		return fmt.Errorf("iscas: quantidade de nomes inválida")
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

// expandir: troca os marcadores do modelo pela data/hora do "documento" e por números sorteados
func expandir(modelo string, quando time.Time) string {
	return reMarcaIsca.ReplaceAllStringFunc(modelo, func(t string) string {
		switch t {
		case "{data}":
			return quando.Format("20060102")
		case "{hora}":
			return quando.Format("150405")
		case "{hhmm}":
			return quando.Format("1504")
		}
		k := int(t[2] - '0')
		lim := 1
		for i := 0; i < k; i++ {
			lim *= 10
		}
		return fmt.Sprintf("%0*d", k, rand.IntN(lim))
	})
}

// regexModelo: reconhece um nome gerado pelo modelo (a isca plantada continua valendo enquanto o modelo existir)
func regexModelo(m string) *regexp.Regexp {
	var sb strings.Builder
	sb.WriteString("(?i)^")
	ult := 0
	for _, loc := range reMarcaIsca.FindAllStringIndex(m, -1) {
		sb.WriteString(regexp.QuoteMeta(m[ult:loc[0]]))
		switch tok := m[loc[0]:loc[1]]; tok {
		case "{data}":
			sb.WriteString(`\d{8}`)
		case "{hora}":
			sb.WriteString(`\d{6}`)
		case "{hhmm}":
			sb.WriteString(`\d{4}`)
		default:
			fmt.Fprintf(&sb, `\d{%c}`, tok[2])
		}
		ult = loc[1]
	}
	sb.WriteString(regexp.QuoteMeta(m[ult:]) + "$")
	return regexp.MustCompile(sb.String())
}

// quandoFicticio: dia útil, horário comercial, nos últimos 6 meses (data do nome e do arquivo)
func quandoFicticio() time.Time {
	for {
		d := time.Now().AddDate(0, 0, -(3 + rand.IntN(180)))
		if d.Weekday() != time.Saturday && d.Weekday() != time.Sunday {
			return time.Date(d.Year(), d.Month(), d.Day(), 8+rand.IntN(10), rand.IntN(60), rand.IntN(60), 0, time.Local)
		}
	}
}

// plantarNova cria uma isca em dir com um modelo ainda não usado ali. inicial = preferir um modelo que
// começa com número (fica entre os primeiros da pasta, onde o ransomware costuma começar).
func plantarNova(dir string, modelos []string, usados map[string]bool, inicial bool) (Isca, error) {
	var cand []string
	for _, m := range modelos {
		if !usados[m] && (!inicial || strings.HasPrefix(m, "{") || (m != "" && m[0] >= '0' && m[0] <= '9')) {
			cand = append(cand, m)
		}
	}
	if len(cand) == 0 {
		for _, m := range modelos {
			if !usados[m] {
				cand = append(cand, m)
			}
		}
	}
	if len(cand) == 0 {
		cand = modelos
	}
	for tentativa := 0; tentativa < 5; tentativa++ {
		m := cand[rand.IntN(len(cand))]
		quando := quandoFicticio()
		p := filepath.Join(dir, expandir(m, quando))
		if _, err := os.Lstat(p); err == nil {
			continue // nome já existe na pasta: sorteia outro
		}
		b, err := gerarDocumento(filepath.Ext(p), quando)
		if err != nil {
			return Isca{}, err
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return Isca{}, fmt.Errorf("isca %s: %w", p, err)
		}
		_ = os.Chtimes(p, quando, quando)
		ocultar(p)
		st, err := os.Stat(p)
		if err != nil {
			return Isca{}, err
		}
		h, n, _ := hashArquivo(p)
		usados[m] = true
		return Isca{Caminho: p, Hash: h, Tamanho: n, Mod: st.ModTime()}, nil
	}
	return Isca{}, fmt.Errorf("isca em %s: sem nome livre", dir)
}

// PlantarIscas garante as iscas nas pastas-alvo: mantém as que estão intactas e cria as que faltam.
// Iscas que não pertencem mais à configuração são apagadas.
func PlantarIscas(c *ConfigIscas, atuais []Isca) ([]Isca, []error) {
	if len(c.Modelos) == 0 {
		return plantarFixas(c, atuais)
	}
	porPasta := c.PorPasta
	if porPasta <= 0 {
		porPasta = 2
	}
	res := make([]*regexp.Regexp, len(c.Modelos))
	for i, m := range c.Modelos {
		res[i] = regexModelo(m)
	}
	modeloDe := func(nome string) string {
		for i, re := range res {
			if re.MatchString(nome) {
				return c.Modelos[i]
			}
		}
		return ""
	}
	// intactas e de um modelo atual, por pasta (a mexida já gerou alerta e sai da lista)
	porDir := map[string][]Isca{}
	for _, i := range atuais {
		if modeloDe(filepath.Base(i.Caminho)) == "" {
			continue
		}
		if h, _, err := hashArquivo(i.Caminho); err != nil || h != i.Hash {
			continue
		}
		d := strings.ToLower(filepath.Dir(i.Caminho))
		porDir[d] = append(porDir[d], i)
	}
	var r []Isca
	var erros []error
	manter := map[string]bool{}
	for _, dir := range pastasAlvo(c) {
		tem := porDir[strings.ToLower(dir)]
		if len(tem) > porPasta {
			tem = tem[:porPasta]
		}
		usados := map[string]bool{}
		inicial := false
		for _, i := range tem {
			ocultar(i.Caminho) // plantadas antes do atributo de sistema (agente até 0.23.1) ganham o atributo
			r = append(r, i)
			manter[strings.ToLower(i.Caminho)] = true
			m := modeloDe(filepath.Base(i.Caminho))
			usados[m] = true
			inicial = inicial || strings.HasPrefix(m, "{")
		}
		for n := len(tem); n < porPasta; n++ {
			i, err := plantarNova(dir, c.Modelos, usados, !inicial)
			if err != nil {
				erros = append(erros, err)
				continue
			}
			inicial = true
			r = append(r, i)
			manter[strings.ToLower(i.Caminho)] = true
		}
	}
	for _, i := range atuais {
		if !manter[strings.ToLower(i.Caminho)] {
			removerIsca(i) // só apaga se estiver intacta (inclui as de nome fixo do formato antigo)
		}
	}
	return r, erros
}

// NomesIscas: nomes dos arquivos vigiados (vão para a configuração do Sysmon desta máquina)
func NomesIscas(l []Isca) []string {
	vistos := map[string]bool{}
	var r []string
	for _, i := range l {
		n := filepath.Base(i.Caminho)
		if !vistos[strings.ToLower(n)] {
			vistos[strings.ToLower(n)] = true
			r = append(r, n)
		}
	}
	sort.Strings(r)
	return r
}

// plantarFixas: formato antigo (os mesmos nomes em toda máquina)
func plantarFixas(c *ConfigIscas, atuais []Isca) ([]Isca, []error) {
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

// AlertaIscaManual: uma isca só, levada para a Lixeira ou apagada pelo Explorer, sem nenhuma cópia
// criptografada — gente arrumando a pasta, não ransomware. Gravidade média: não isola a máquina.
func AlertaIscaManual(m Mudanca, como, usuario, programa string) map[string]string {
	d := AlertaIsca(m)
	d["nivel"], d["titulo"] = "medium", "Arquivo-isca apagado (provável ação manual)"
	quem := "um usuário"
	if usuario != "" {
		quem = usuario
	}
	d["descricao"] = fmt.Sprintf("O arquivo-isca oculto foi %s por %s. Um ransomware altera ou renomeia vários arquivos de uma vez; "+
		"aqui foi um só, apagado à mão. Confirme com quem usa a máquina e oriente a equipe a não apagar arquivos ocultos das pastas dos usuários.", como, quem)
	d["acao"], d["como"] = "apagado", como
	if usuario != "" {
		d["User"] = usuario
	}
	if programa != "" {
		d["Image"] = programa
	}
	return d
}

// caminhoOriginalLixeira: lê um $I… da Lixeira do Windows (versão 1: caminho fixo de 260 caracteres;
// versão 2: tamanho + caminho) e devolve o caminho original do arquivo apagado
func caminhoOriginalLixeira(b []byte) string {
	if len(b) < 28 {
		return ""
	}
	var u []uint16
	switch binary.LittleEndian.Uint64(b[0:8]) {
	case 1:
		for i := 24; i+1 < len(b) && i < 24+520; i += 2 {
			u = append(u, binary.LittleEndian.Uint16(b[i:]))
		}
	case 2:
		n := int(binary.LittleEndian.Uint32(b[24:28]))
		for i := 0; i < n && 28+2*i+1 < len(b); i++ {
			u = append(u, binary.LittleEndian.Uint16(b[28+2*i:]))
		}
	default:
		return ""
	}
	s := string(utf16.Decode(u))
	if k := strings.IndexByte(s, 0); k >= 0 {
		s = s[:k]
	}
	return s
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
