// Pacote backup: backup das pastas da estação com o restic (BSD-2, binário oficial com versão e
// SHA-256 fixos aqui), num repositório no Central. O Central fala o protocolo REST do restic e só
// aceita arquivos NOVOS: o agente não consegue apagar nem sobrescrever versões (um ransomware na
// máquina também não). Quem limpa versões antigas é o Central.
//
// O plano (pastas, horário, banda, senha do repositório) chega no check-in. O agendamento é local:
// passou do horário e o último backup bom é de antes dele → faz (máquina desligada às 22h faz quando ligar).
package backup

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ResticVersao = "0.19.1"

type binario struct {
	sha     string
	tamanho int64
}

// restic_0.19.1 oficial (SHA256SUMS assinado pela chave do projeto, CF8F18F2844575973F79D4E191A6868BD3F7A907)
var binarios = map[string]binario{
	"windows": {"b0dd1fd21eea5d8fe1325f55f7118213c21f36de8a261e04c0624a5ab9fd7830", 31660032},
	"linux":   {"20d4142678d0d95ec11a4759def1b73fd9190abc9ca19e4b62d067c0b387e639", 30941346},
}

func nomeBinario(so string) string {
	if so == "windows" {
		return "restic-" + ResticVersao + "-windows-amd64.exe"
	}
	return "restic-" + ResticVersao + "-linux-amd64"
}

type Plano struct {
	Ligado    bool     `json:"ligado"`
	Pastas    []string `json:"pastas"`
	Exclusoes []string `json:"exclusoes"`
	Horario   string   `json:"horario"`
	BandaKbps *int     `json:"bandaKbps"`
	Senha     string   `json:"senha"`
	// pastas sincronizadas (OneDrive, Google Drive espelhado) entram no @usuarios
	Nuvem bool `json:"nuvem"`
}

type Resultado struct {
	Tipo              string `json:"tipo"`
	Origem            string `json:"origem"`
	Inicio            string `json:"inicio"`
	Fim               string `json:"fim"`
	Sucesso           bool   `json:"sucesso"`
	Parcial           bool   `json:"parcial"`
	Snapshot          string `json:"snapshot,omitempty"`
	ArquivosNovos     *int64 `json:"arquivosNovos,omitempty"`
	ArquivosAlterados *int64 `json:"arquivosAlterados,omitempty"`
	ArquivosTotal     *int64 `json:"arquivosTotal,omitempty"`
	BytesTotal        *int64 `json:"bytesTotal,omitempty"`
	BytesEnviados     *int64 `json:"bytesEnviados,omitempty"`
	Destino           string `json:"destino,omitempty"`
	PuladosNuvem      *int64 `json:"puladosNuvem,omitempty"`
	Erro              string `json:"erro,omitempty"`
}

// Resumo curto para o resultado do comando
func (r Resultado) Resumo() string {
	if r.Tipo == "restauracao" {
		if r.Sucesso {
			return "arquivos restaurados em " + r.Destino
		}
		return "restauração falhou: " + r.Erro
	}
	if !r.Sucesso {
		return "backup falhou: " + r.Erro
	}
	s := "backup concluído"
	if r.BytesEnviados != nil {
		s += fmt.Sprintf(" (%s enviados)", tamanho(*r.BytesEnviados))
	}
	if r.Parcial {
		s += "; alguns arquivos não puderam ser lidos: " + r.Erro
	}
	return s
}

func tamanho(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", b/1024)
	}
}

// Ambiente: o que o gestor precisa do resto do agente
type Ambiente struct {
	Pasta   string // pasta de estado do agente (o backup usa <Pasta>/backup)
	Central string // https://agentes.nscontrol.com.br
	// conexão com o Central (a do agente: mTLS com o certificado da estação)
	Transporte http.RoundTripper
	// arquivos que nunca entram no backup (as iscas do EDR: copiá-las só gasta espaço)
	Ignorar func() []string
	Baixar  func(caminho string, w io.Writer, n int64) error // GET autenticado no Central
	SO      string                                           // runtime.GOOS (testes trocam)
	Restic  string                                           // testes: binário já pronto (não baixa)
}

type situacao struct {
	Hash          string    `json:"hash"`
	Plano         *Plano    `json:"plano"`
	UltimoSucesso time.Time `json:"ultimoSucesso"`
	Falhas        int       `json:"falhas"`
	Proxima       time.Time `json:"proxima"`
}

type Gestor struct {
	amb     Ambiente
	mu      sync.Mutex // estado
	rodando sync.Mutex // um backup/restauração de cada vez
	sit     situacao
	ocupado bool
	repo    string // repassador local da execução atual (protegido por rodando)
}

func (g *Gestor) dir() string { return filepath.Join(g.amb.Pasta, "backup") }

func Novo(amb Ambiente) *Gestor {
	if amb.SO == "" {
		amb.SO = runtime.GOOS
	}
	g := &Gestor{amb: amb}
	if b, err := os.ReadFile(filepath.Join(g.dir(), "plano.json")); err == nil {
		_ = json.Unmarshal(b, &g.sit)
	}
	return g
}

func (g *Gestor) salvar() error {
	if err := os.MkdirAll(g.dir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(g.sit, "", "  ")
	tmp := filepath.Join(g.dir(), "plano.json.novo")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(g.dir(), "plano.json"))
}

// Hash do plano guardado ("" = nenhum); vai no check-in
func (g *Gestor) Hash() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sit.Hash
}

func (g *Gestor) Plano() *Plano {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sit.Plano
}

var reHorario = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)

// Definir guarda o plano novo. No primeiro plano, o primeiro backup fica para o horário marcado
// (não sai no meio do expediente; para já, existe o "Fazer backup agora").
func (g *Gestor) Definir(hash string, p *Plano, agora time.Time) error {
	if p != nil && (!reHorario.MatchString(p.Horario) || len(p.Pastas) == 0 || len(p.Pastas) > 50 || len(p.Exclusoes) > 100 || len(p.Senha) < 16) {
		return errors.New("plano de backup inválido")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sit.Plano == nil && g.sit.UltimoSucesso.IsZero() {
		g.sit.UltimoSucesso = agora
	}
	g.sit.Hash, g.sit.Plano = hash, p
	g.sit.Falhas, g.sit.Proxima = 0, time.Time{}
	return g.salvar()
}

// Devido: o plano está ligado, passou do horário e o último backup bom é de antes dele
func (g *Gestor) Devido(agora time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.sit.Plano
	if p == nil || !p.Ligado || g.ocupado || agora.Before(g.sit.Proxima) {
		return false
	}
	m := reHorario.FindStringSubmatch(p.Horario)
	if m == nil {
		return false
	}
	h, _ := strconv.Atoi(m[1])
	mi, _ := strconv.Atoi(m[2])
	alvo := time.Date(agora.Year(), agora.Month(), agora.Day(), h, mi, 0, 0, agora.Location())
	if agora.Before(alvo) {
		alvo = alvo.AddDate(0, 0, -1)
	}
	return g.sit.UltimoSucesso.Before(alvo)
}

func (g *Gestor) registrar(r Resultado, agora time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Sucesso {
		g.sit.UltimoSucesso, g.sit.Falhas, g.sit.Proxima = agora, 0, time.Time{}
	} else {
		g.sit.Falhas++
		espera := time.Hour
		switch {
		case strings.Contains(r.Erro, "cota") || strings.Contains(r.Erro, "507"):
			espera = 12 * time.Hour
		case g.sit.Falhas >= 3:
			espera = 6 * time.Hour
		}
		g.sit.Proxima = agora.Add(espera)
	}
	_ = g.salvar()
}

// ── restic ──────────────────────────────────────────────────────────────────────────────────────

func confere(arq string, b binario) error {
	f, err := os.Open(arq)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != b.tamanho || hex.EncodeToString(h.Sum(nil)) != b.sha {
		return errors.New("restic com hash diferente do esperado")
	}
	return nil
}

// restic: baixa do Central na primeira vez e confere o SHA-256 a cada uso
func (g *Gestor) restic() (string, error) {
	if g.amb.Restic != "" {
		return g.amb.Restic, nil
	}
	b, ok := binarios[g.amb.SO]
	if !ok {
		return "", fmt.Errorf("backup não disponível em %s", g.amb.SO)
	}
	arq := filepath.Join(g.dir(), nomeBinario(g.amb.SO))
	if confere(arq, b) == nil {
		return arq, nil
	}
	if err := os.MkdirAll(g.dir(), 0o700); err != nil {
		return "", err
	}
	tmp := arq + ".baixando"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return "", err
	}
	err = g.amb.Baixar("/v1/ferramentas/"+nomeBinario(g.amb.SO), f, b.tamanho)
	f.Close()
	if err == nil {
		err = confere(tmp, b)
	}
	if err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("baixar o restic: %w", err)
	}
	return arq, os.Rename(tmp, arq)
}

// Repassador local: o restic fala HTTP com 127.0.0.1/<segredo>/ e o agente leva ao Central pela mesma
// conexão mTLS do resto (certificado, CA embutida, IPs fixos da estação isolada). A chave da estação
// nunca é entregue ao restic, e outro programa da máquina não usa o repassador sem o segredo.
func (g *Gestor) preparar() ([]string, func(), error) {
	_ = os.Remove(filepath.Join(g.dir(), "cliente.pem")) // a 0.20.0 gravava a chave aqui para o restic
	if g.amb.Transporte == nil {
		return nil, nil, errors.New("sem conexão com o Central")
	}
	alvo, err := url.Parse(strings.TrimRight(g.amb.Central, "/"))
	if err != nil || alvo.Host == "" {
		return nil, nil, fmt.Errorf("endereço do Central inválido: %q", g.amb.Central)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	prefixo := "/" + hex.EncodeToString(b)
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = alvo.Scheme, alvo.Host, alvo.Host
			pr.Out.URL.Path, pr.Out.URL.RawPath = "/v1/backup/repo"+strings.TrimPrefix(pr.In.URL.Path, prefixo), ""
		},
		Transport:     g.amb.Transporte,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	srv := &http.Server{ReadHeaderTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != prefixo && !strings.HasPrefix(r.URL.Path, prefixo+"/") {
			http.NotFound(w, r)
			return
		}
		rp.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	g.repo = "rest:http://" + ln.Addr().String() + prefixo + "/"
	return []string{"--cache-dir", filepath.Join(g.dir(), "cache")}, func() { _ = srv.Close() }, nil
}

func (g *Gestor) comando(ctx context.Context, exe string, senha string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, exe, args...)
	// ambiente mínimo: nada de proxy (como o resto do agente) nem variáveis RESTIC_* herdadas
	env := []string{"RESTIC_REPOSITORY=" + g.repo, "RESTIC_PASSWORD=" + senha, "RESTIC_PROGRESS_FPS=0.0166"}
	for _, v := range []string{"SystemRoot", "SystemDrive", "TEMP", "TMP", "LOCALAPPDATA", "PATH", "HOME", "USERPROFILE", "ProgramData"} {
		if x, ok := os.LookupEnv(v); ok {
			env = append(env, v+"="+x)
		}
	}
	c.Env = env
	baixaPrioridade(c)
	return c
}

func ultimas(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return s
}

// repositório ainda não existe: restic init (código 10 = "repository does not exist", restic ≥ 0.17)
func (g *Gestor) garantirRepositorio(ctx context.Context, exe, senha string, base []string) error {
	c := g.comando(ctx, exe, senha, append(append([]string{}, base...), "cat", "config", "-q")...)
	out, err := c.CombinedOutput()
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if !(errors.As(err, &ee) && ee.ExitCode() == 10) {
		return fmt.Errorf("abrir o repositório: %s", ultimas(string(out), 300))
	}
	out, err = g.comando(ctx, exe, senha, append(append([]string{}, base...), "init", "-q")...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("criar o repositório: %s", ultimas(string(out), 300))
	}
	return nil
}

// pastas sincronizadas com a nuvem no perfil do usuário: OneDrive (pessoal e "OneDrive - Empresa") e a
// pasta espelhada do Google Drive. O Google Drive em "unidade G:" (streaming) não entra.
func pastasNuvem(perfil string) []string {
	var r []string
	itens, _ := os.ReadDir(perfil)
	for _, i := range itens {
		n := strings.ToLower(i.Name())
		if i.IsDir() && (n == "onedrive" || strings.HasPrefix(n, "onedrive - ") || n == "my drive" || n == "meu drive" || n == "google drive") {
			r = append(r, filepath.Join(perfil, i.Name()))
		}
	}
	return r
}

// pastas reais a partir do plano ("@usuarios" = Documentos, Área de Trabalho e Imagens de cada usuário;
// com nuvem, também as pastas sincronizadas)
func Expandir(pastas []string, raizUsuarios string, nuvem bool) []string {
	var r []string
	visto := map[string]bool{}
	add := func(p string) {
		if st, err := os.Stat(p); err == nil && st.IsDir() && !visto[strings.ToLower(p)] {
			visto[strings.ToLower(p)] = true
			r = append(r, p)
		}
	}
	for _, p := range pastas {
		if p != "@usuarios" {
			if _, err := os.Stat(p); err == nil && !visto[strings.ToLower(p)] {
				visto[strings.ToLower(p)] = true
				r = append(r, p)
			}
			continue
		}
		itens, _ := os.ReadDir(raizUsuarios)
		for _, u := range itens {
			n := strings.ToLower(u.Name())
			if !u.IsDir() || n == "public" || n == "default" || n == "default user" || n == "all users" || strings.HasPrefix(n, "defaultapppool") {
				continue
			}
			for _, sub := range []string{"Documents", "Desktop", "Pictures"} {
				add(filepath.Join(raizUsuarios, u.Name(), sub))
			}
			if nuvem {
				for _, d := range pastasNuvem(filepath.Join(raizUsuarios, u.Name())) {
					add(d)
				}
			}
		}
	}
	return r
}

var exclusoesPadrao = map[string][]string{
	"windows": {"$RECYCLE.BIN", "System Volume Information", "Thumbs.db", "desktop.ini", "~$*", "*.tmp", "pagefile.sys", "hiberfil.sys", "swapfile.sys"},
	"linux":   {"/proc", "/sys", "/dev", "/run", "/tmp", "lost+found"},
}

type resumoRestic struct {
	Tipo              string `json:"message_type"`
	ArquivosNovos     int64  `json:"files_new"`
	ArquivosAlterados int64  `json:"files_changed"`
	DadosAdicionados  int64  `json:"data_added_packed"`
	DadosAdicionados2 int64  `json:"data_added"`
	TotalArquivos     int64  `json:"total_files_processed"`
	TotalBytes        int64  `json:"total_bytes_processed"`
	Snapshot          string `json:"snapshot_id"`
	Erro              *struct {
		Mensagem string `json:"message"`
	} `json:"error"`
	Item string `json:"item"`
}

// LerSaida interpreta a saída --json do restic backup: o resumo e os primeiros erros de leitura
func LerSaida(r io.Reader) (*resumoRestic, []string) {
	var resumo *resumoRestic
	var erros []string
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64*1024), 1024*1024)
	for s.Scan() {
		var x resumoRestic
		if json.Unmarshal(s.Bytes(), &x) != nil {
			continue
		}
		switch x.Tipo {
		case "summary":
			y := x
			resumo = &y
		case "error":
			if len(erros) < 5 && x.Erro != nil {
				erros = append(erros, strings.TrimSpace(x.Item+": "+x.Erro.Mensagem))
			}
		}
	}
	return resumo, erros
}

func agoraISO() string { return time.Now().Format(time.RFC3339) }

// Executar faz um backup agora (origem "agendado" ou "manual")
func (g *Gestor) Executar(ctx context.Context, origem string) Resultado {
	r := Resultado{Tipo: "backup", Origem: origem, Inicio: agoraISO()}
	fim := func(err error) Resultado {
		r.Fim = agoraISO()
		if err != nil {
			r.Sucesso, r.Erro = false, ultimas(err.Error(), 1500)
		}
		g.registrar(r, time.Now())
		return r
	}
	g.rodando.Lock()
	defer g.rodando.Unlock()
	g.mu.Lock()
	p := g.sit.Plano
	g.ocupado = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.ocupado = false; g.mu.Unlock() }()
	if p == nil || !p.Ligado {
		return fim(errors.New("backup desligado nesta estação"))
	}
	exe, err := g.restic()
	if err != nil {
		return fim(err)
	}
	base, fechar, err := g.preparar()
	if err != nil {
		return fim(err)
	}
	defer fechar()
	if err := g.garantirRepositorio(ctx, exe, p.Senha, base); err != nil {
		return fim(err)
	}
	raiz := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	pastas := Expandir(p.Pastas, raiz, p.Nuvem)
	if len(pastas) == 0 {
		return fim(errors.New("nenhuma das pastas do plano existe nesta máquina"))
	}
	args := append(append([]string{}, base...), "backup", "--json", "--host", "estacao", "--tag", "nscontrol", "--exclude-caches")
	if g.amb.SO == "windows" {
		args = append(args, "--use-fs-snapshot") // VSS: copia arquivo aberto (planilha, banco local)
	}
	if p.BandaKbps != nil && *p.BandaKbps > 0 {
		args = append(args, "--limit-upload", strconv.Itoa(max(*p.BandaKbps/8, 8)))
	}
	// arquivos só na nuvem (sob demanda): nunca lidos — o Windows baixaria cada um (vale para qualquer pasta)
	if soNuvem := SoNaNuvem(pastas); len(soNuvem) > 0 {
		arq := filepath.Join(g.dir(), "so-na-nuvem.txt")
		var b strings.Builder
		for _, c := range soNuvem {
			b.WriteString(PadraoExato(c) + "\n")
		}
		if err := os.WriteFile(arq, []byte(b.String()), 0o600); err != nil {
			return fim(err)
		}
		args = append(args, "--exclude-file", arq)
		n := int64(len(soNuvem))
		r.PuladosNuvem = &n
	}
	for _, e := range append(append(append([]string{}, exclusoesPadrao[g.amb.SO]...), p.Exclusoes...), g.ignorados()...) {
		args = append(args, "--exclude", e)
	}
	args = append(args, pastas...)
	c := g.comando(ctx, exe, p.Senha, args...)
	saida, err := c.StdoutPipe()
	if err != nil {
		return fim(err)
	}
	var stderr strings.Builder
	c.Stderr = &limitado{w: &stderr, n: 8000}
	if err := c.Start(); err != nil {
		return fim(err)
	}
	resumo, erros := LerSaida(saida)
	err = c.Wait()
	codigo := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		codigo = ee.ExitCode()
	} else if err != nil {
		return fim(err)
	}
	if resumo != nil {
		r.Snapshot = resumo.Snapshot
		enviados := resumo.DadosAdicionados
		if enviados == 0 {
			enviados = resumo.DadosAdicionados2
		}
		r.ArquivosNovos, r.ArquivosAlterados, r.ArquivosTotal = &resumo.ArquivosNovos, &resumo.ArquivosAlterados, &resumo.TotalArquivos
		r.BytesTotal, r.BytesEnviados = &resumo.TotalBytes, &enviados
	}
	switch {
	case codigo == 0 && resumo != nil:
		r.Sucesso = true
	case codigo == 3 && resumo != nil && resumo.Snapshot != "":
		// a versão foi gravada, mas faltaram arquivos (em uso sem VSS, sem permissão)
		r.Sucesso, r.Parcial, r.Erro = true, true, strings.Join(erros, "; ")
	default:
		msg := ultimas(stderr.String(), 1200)
		if msg == "" {
			msg = strings.Join(erros, "; ")
		}
		return fim(fmt.Errorf("restic saiu com código %d: %s", codigo, msg))
	}
	return fim(nil)
}

// nomes dos arquivos a ignorar como padrão do restic ("[" escapado, "!" inicial vira "?"; os nomes das iscas não têm * nem ?)
func (g *Gestor) ignorados() []string {
	if g.amb.Ignorar == nil {
		return nil
	}
	visto := map[string]bool{}
	var r []string
	for _, c := range g.amb.Ignorar() {
		n := strings.ReplaceAll(filepath.Base(strings.ReplaceAll(c, `\`, "/")), "[", "[[]")
		if strings.HasPrefix(n, "!") { // no restic, "!" no começo nega o padrão ("não excluir")
			n = "?" + n[1:]
		}
		if n != "" && n != "." && n != "/" && !visto[n] {
			visto[n] = true
			r = append(r, n)
		}
	}
	return r
}

// PadraoExato: caminho como padrão do restic que casa só com ele. No arquivo de exclusões o restic
// expande variáveis ($NOME) e trata "[" como classe: "$" vira "?" (casa com o próprio "$") e "[" vira "[[]".
func PadraoExato(c string) string {
	return strings.NewReplacer("[", "[[]", "$", "?").Replace(c)
}

var reVersao = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

var pastaRestauracaoLinux = "/var/restaurado-nscontrol"

// PastaRestauracao: sempre uma pasta nova (nunca sobrescreve os arquivos atuais)
func PastaRestauracao(so string, agora time.Time) string {
	marca := agora.Format("2006-01-02_150405")
	if so == "windows" {
		d := os.Getenv("SystemDrive")
		if d == "" {
			d = "C:"
		}
		return filepath.Join(d+`\`, "Restaurado-NSControl", marca)
	}
	return filepath.Join(pastaRestauracaoLinux, marca)
}

// Restaurar põe os caminhos da versão numa pasta nova da própria estação
func (g *Gestor) Restaurar(ctx context.Context, versao string, caminhos []string) Resultado {
	r := Resultado{Tipo: "restauracao", Origem: "manual", Inicio: agoraISO()}
	fim := func(err error) Resultado {
		r.Fim = agoraISO()
		if err != nil {
			r.Erro = ultimas(err.Error(), 1500)
		} else {
			r.Sucesso = true
		}
		return r
	}
	if !reVersao.MatchString(versao) || len(caminhos) == 0 || len(caminhos) > 50 {
		return fim(errors.New("parâmetros inválidos"))
	}
	g.rodando.Lock()
	defer g.rodando.Unlock()
	p := g.Plano()
	if p == nil {
		return fim(errors.New("esta estação não tem plano de backup"))
	}
	exe, err := g.restic()
	if err != nil {
		return fim(err)
	}
	base, fechar, err := g.preparar()
	if err != nil {
		return fim(err)
	}
	defer fechar()
	destino := PastaRestauracao(g.amb.SO, time.Now())
	if err := os.MkdirAll(destino, 0o755); err != nil {
		return fim(err)
	}
	r.Destino = destino
	args := append(append([]string{}, base...), "restore", versao, "--target", destino)
	for _, c := range caminhos {
		if !strings.HasPrefix(c, "/") || strings.ContainsAny(c, "\x00\n\r") {
			return fim(errors.New("caminho inválido"))
		}
		args = append(args, "--include", c)
	}
	out, err := g.comando(ctx, exe, p.Senha, args...).CombinedOutput()
	if err != nil {
		return fim(fmt.Errorf("%v: %s", err, ultimas(string(out), 1000)))
	}
	return fim(nil)
}

type limitado struct {
	w io.Writer
	n int
}

func (l *limitado) Write(b []byte) (int, error) {
	if l.n > 0 {
		k := min(len(b), l.n)
		l.n -= k
		_, _ = l.w.Write(b[:k])
	}
	return len(b), nil
}
