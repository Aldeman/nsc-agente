// Pacote laco: o ciclo de vida do agente. O check-in roda no laço principal e NUNCA espera coleta:
// as coletas rodam numa fila própria, uma de cada vez, com tempo máximo e proteção contra pânico.
package laco

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
	"nscontrol.com.br/agente/internal/ajuda"
	"nscontrol.com.br/agente/internal/atualizacao"
	"nscontrol.com.br/agente/internal/backup"
	"nscontrol.com.br/agente/internal/cliente"
	"nscontrol.com.br/agente/internal/coleta"
	"nscontrol.com.br/agente/internal/comandos"
	"nscontrol.com.br/agente/internal/conteudo"
	"nscontrol.com.br/agente/internal/edr"
	"nscontrol.com.br/agente/internal/estado"
	"nscontrol.com.br/agente/internal/instalador"
	"nscontrol.com.br/agente/internal/remoto"
)

func init() {
	for id := range instalador.Catalogo {
		comandos.ItensPrograma[id] = true
	}
	for id := range coleta.Correcoes {
		comandos.ItensCorrecao[id] = true
	}
}

var tempoMaxColeta = 3 * time.Minute

type resultado struct {
	hash  string
	dados any
}

type Agente struct {
	Versao  string
	Estado  *estado.Estado
	Cliente *cliente.Cliente
	// Coletores: nil = os do sistema (coleta.Coletores); os testes injetam os seus
	Coletores []coleta.Coletor
	// Exe: caminho do executável que a atualização substitui
	Exe string
	// ChaveComandos: nil = a embutida (os testes injetam a sua)
	ChaveComandos ed25519.PublicKey

	mu         sync.Mutex
	ultimos    map[string]resultado
	removida   bool
	checkin    time.Duration
	diag       *diagnostico
	rodando    map[string]bool // coleta abandonada por tempo e ainda presa: não empilha outra
	reiniciar  bool
	instalando sync.Mutex
	fila       chan coleta.Coletor
	porTipo    map[string]coleta.Coletor
	forcar     map[string]bool      // "coletar agora": envia mesmo sem mudança
	recusadas  map[string]time.Time // versão oferecida que falhou ao aplicar → até quando não tenta de novo
	motor      atomic.Pointer[edr.Motor]
	sysmonEm   time.Time   // última conferência do Sysmon (instalar/atualizar configuração)
	sysmonJa   atomic.Bool // conteúdo novo com outra configuração do Sysmon: conferir sem esperar 6 h
	conteudo   atomic.Pointer[conteudo.Conteudo]
	falhas     edr.ContadorFalhas // senhas erradas em sequência (4625)
	backup     *backup.Gestor
	agora      chan struct{} // o Central pediu check-in já (sinal do acesso remoto)
}

// variação aleatória (±frac) para 200 máquinas ligadas às 8h não baterem no Central juntas
func variar(d time.Duration, frac float64) time.Duration {
	return time.Duration(float64(d) * (1 + frac*(2*rand.Float64()-1)))
}

// Executar devolve atualizacao.ErrReiniciar quando uma versão nova foi instalada.
func (a *Agente) Executar(ctx context.Context) error {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("pânico no laço principal: %v", r)
			panic(r)
		}
	}()
	a.ultimos = map[string]resultado{}
	a.rodando = map[string]bool{}
	a.checkin = 60 * time.Second
	a.diag = novoDiagnostico()
	a.recusadas = map[string]time.Time{}
	if chave, err := a.chave(); err == nil {
		// regras do EDR, Sysmon e plano do firewall: o último conteúdo que o Central mandou
		if c, err := conteudo.Carregar(a.Estado.Pasta, chave); err == nil {
			a.aplicarConteudo(c)
		} else if !errors.Is(err, os.ErrNotExist) {
			a.diag.erro("conteúdo guardado: %v", err)
		}
	}
	if ips, isolada := edr.Isolada(a.Estado.Pasta); isolada && len(ips) > 0 {
		log.Printf("estação isolada: falando com o Central direto por %v", ips)
		a.Cliente.FixarIPs(ips)
	}
	if a.Estado.UltimaFalha != "" {
		a.diag.erro("atualização anterior: %s", a.Estado.UltimaFalha)
	}
	log.Printf("agente %s iniciado (estação %s)", a.Versao, a.Estado.Estacao)

	coletores := a.Coletores
	if coletores == nil {
		coletores = coleta.Coletores()
	}
	a.forcar = map[string]bool{}
	a.porTipo = map[string]coleta.Coletor{}
	for _, c := range coletores {
		a.porTipo[c.Tipo] = c
	}
	fila := make(chan coleta.Coletor, 16)
	a.fila = fila
	go a.trabalhador(ctx, fila)
	go a.vigiarEventos(ctx)
	go a.vigiarIscas(ctx)
	a.backup = backup.Novo(backup.Ambiente{Pasta: a.Estado.Pasta, Central: a.Cliente.Base(), Transporte: a.Cliente.Transporte(), Baixar: a.Cliente.Baixar,
		Ignorar: func() []string {
			var l []string
			for _, i := range edr.CarregarIscas(a.Estado.Pasta) {
				l = append(l, i.Caminho)
			}
			return l
		}})
	go a.vigiarBackup(ctx)
	a.agora = make(chan struct{}, 1)
	if runtime.GOOS == "windows" {
		go a.vigiarSinal(ctx)
	}
	if runtime.GOOS == "windows" {
		// botão "Pedir ajuda ao suporte" (formulário em 127.0.0.1 + atalho no menu Iniciar)
		aj := ajuda.Novo(func(c context.Context, msg, contato string) error {
			return a.Cliente.Post("/v1/ajuda", map[string]any{"mensagem": msg, "contato": contato, "usuario": usuarioLogado(), "retrato": coleta.RetratoAjuda(c)}, nil)
		})
		if err := aj.Escutar(ctx); err != nil {
			a.diag.erro("pedir ajuda: %v", err)
		} else if err := ajuda.CriarAtalho(a.Exe); err != nil {
			a.diag.erro("atalho do pedir ajuda: %v", err)
		}
	}
	proxima := map[string]time.Time{}
	for _, c := range coletores {
		proxima[c.Tipo] = time.Now()
	}
	proxCheckin := time.Now() // o primeiro check-in sai antes de qualquer coleta

	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		if a.estaRemovida() {
			log.Printf("estação removida no Central: o agente parou. Reinstale com um código novo para voltar.")
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(6 * time.Hour):
				a.mu.Lock()
				a.removida = false
				a.mu.Unlock()
			}
		}
		agora := time.Now()
		if !agora.Before(proxCheckin) {
			a.fazerCheckin()
			proxCheckin = time.Now().Add(variar(a.checkin, 0.25))
			if a.reiniciar {
				return atualizacao.ErrReiniciar
			}
		}
		for _, c := range coletores {
			if agora.Before(proxima[c.Tipo]) {
				continue
			}
			select {
			case fila <- c:
				proxima[c.Tipo] = time.Now().Add(variar(c.Intervalo, 0.1))
			default: // fila cheia: tenta no próximo giro
			}
		}
		select {
		case <-ctx.Done():
			log.Printf("agente encerrado")
			return nil
		case <-t.C:
		case <-a.agora:
			proxCheckin = time.Now()
		}
	}
}

func (a *Agente) estaRemovida() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.removida
}

func (a *Agente) trabalhador(ctx context.Context, fila <-chan coleta.Coletor) {
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-fila:
			a.coletar(ctx, c)
		}
	}
}

func (a *Agente) coletar(ctx context.Context, c coleta.Coletor) {
	a.mu.Lock()
	if a.rodando[c.Tipo] {
		a.mu.Unlock()
		a.diag.erro("coleta %s anterior ainda presa; pulando", c.Tipo)
		return
	}
	a.rodando[c.Tipo] = true
	a.mu.Unlock()

	type saida struct {
		dados any
		err   error
	}
	fim := make(chan saida, 1)
	limite := tempoMaxColeta
	if c.TempoMax > limite {
		limite = c.TempoMax
	}
	cctx, cancel := context.WithTimeout(ctx, limite)
	defer cancel()
	inicio := time.Now()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fim <- saida{err: fmt.Errorf("pânico: %v", r)}
			}
			a.mu.Lock()
			a.rodando[c.Tipo] = false
			a.mu.Unlock()
		}()
		d, err := c.Coletar(cctx)
		fim <- saida{d, err}
	}()

	var s saida
	select {
	case s = <-fim:
	case <-cctx.Done():
		s.err = fmt.Errorf("passou de %s; abandonada", limite)
	}
	a.diag.coleta(c.Tipo, inicio, s.err)
	if s.err != nil {
		a.diag.erro("coleta %s falhou: %v", c.Tipo, s.err)
		return
	}
	h, _, err := coleta.Hash(s.dados)
	if err != nil {
		a.diag.erro("coleta %s: %v", c.Tipo, err)
		return
	}
	a.mu.Lock()
	a.ultimos[c.Tipo] = resultado{hash: h, dados: s.dados}
	forcada := a.forcar[c.Tipo]
	delete(a.forcar, c.Tipo)
	a.mu.Unlock()
	if forcada || h != a.Estado.HashEnviado(c.Tipo) {
		log.Printf("coleta %s mudou (%s); enviando", c.Tipo, time.Since(inicio).Round(time.Millisecond))
		a.enviar(c.Tipo)
	}
}

func (a *Agente) enviar(tipo string) {
	a.mu.Lock()
	r, ok := a.ultimos[tipo]
	a.mu.Unlock()
	if !ok {
		return
	}
	err := a.Cliente.Post("/v1/coleta", map[string]any{"tipo": tipo, "hash": r.hash, "dados": r.dados}, nil)
	if a.tratarErro("envio da coleta "+tipo, err) {
		return
	}
	a.Estado.MarcarEnviado(tipo, r.hash)
}

func (a *Agente) fazerCheckin() {
	hashes := map[string]string{}
	a.mu.Lock()
	for t, r := range a.ultimos {
		hashes[t] = r.hash
	}
	a.mu.Unlock()
	var resp struct {
		CheckinSegundos    int                 `json:"checkinSegundos"`
		QuerColetas        []string            `json:"querColetas"`
		RenovarCertificado bool                `json:"renovarCertificado"`
		Atualizacao        *atualizacao.Oferta `json:"atualizacao"`
		Comandos           []comandos.Assinado `json:"comandos"`
		Conteudo           *conteudo.Assinado  `json:"conteudo"`
		EDRExcecoes        *struct {
			Hash  string              `json:"hash"`
			Itens []estado.ExcecaoEDR `json:"itens"`
		} `json:"edrExcecoes"`
		// Monitoramento da rede (só firewall): equipamentos que este agente checa a cada minuto
		Monitor *struct {
			Hash  string               `json:"hash"`
			Alvos []coleta.AlvoMonitor `json:"alvos"`
		} `json:"monitor"`
		// plano de backup da estação (só quando muda; nil = sem plano)
		Backup *struct {
			Hash  string        `json:"hash"`
			Plano *backup.Plano `json:"plano"`
		} `json:"backup"`
	}
	hashConteudo := ""
	if c := a.conteudo.Load(); c != nil {
		hashConteudo = c.Hash()
	}
	corpo := map[string]any{
		"agenteVersao": a.Versao, "usuarioLogado": usuarioLogado(), "hashes": hashes, "diagnostico": a.diag.resumo(),
		"conteudoHash": hashConteudo,
	}
	if a.backup != nil {
		corpo["backupHash"] = a.backup.Hash()
	}
	if runtime.GOOS == "linux" {
		corpo["monitorHash"] = coleta.HashMonitor() // o Central só manda a lista a firewall
	}
	if m := coleta.ModoUSB(); m != "" {
		corpo["usb"] = m // o Central compara com a política e manda usb.politica se for diferente
	}
	if runtime.GOOS == "windows" {
		_, isolada := edr.Isolada(a.Estado.Pasta)
		corpo["edr"] = map[string]any{"ligado": a.Estado.EDRLigado(), "sysmon": edr.SituacaoSysmon(a.Estado.Pasta), "isolada": isolada}
		hash, _ := a.Estado.Excecoes()
		corpo["edrExcecoesHash"] = hash
	}
	err := a.Cliente.Post("/v1/checkin", corpo, &resp)
	if a.tratarErro("check-in", err) {
		return
	}
	if de, ok := atualizacao.Confirmar(a.Estado, a.Versao, a.Exe); ok {
		log.Printf("atualização confirmada: %s → %s", de, a.Versao)
	}
	if resp.Atualizacao != nil && a.Estado.Pendente == nil && a.Exe != "" {
		a.atualizar(*resp.Atualizacao)
	}
	if resp.CheckinSegundos >= 15 && resp.CheckinSegundos <= 3600 {
		a.checkin = time.Duration(resp.CheckinSegundos) * time.Second
	}
	for _, t := range resp.QuerColetas {
		log.Printf("o Central pediu a coleta %s", t)
		a.enviar(t)
	}
	if resp.RenovarCertificado {
		a.renovar()
	}
	if resp.Conteudo != nil {
		a.receberConteudo(*resp.Conteudo)
	}
	if x := resp.EDRExcecoes; x != nil && len(x.Itens) <= 5000 {
		a.Estado.DefinirExcecoes(x.Hash, x.Itens)
		if m := a.motor.Load(); m != nil {
			m.DefinirExcecoes(paresExcecoes(x.Itens))
		}
		log.Printf("EDR: %d exceção(ões) recebida(s) do Central", len(x.Itens))
	}
	if m := resp.Monitor; m != nil {
		n := coleta.DefinirAlvosMonitor(m.Hash, m.Alvos)
		log.Printf("monitoramento da rede: %d equipamento(s) a checar", n)
	}
	if b := resp.Backup; b != nil && a.backup != nil {
		if err := a.backup.Definir(b.Hash, b.Plano, time.Now()); err != nil {
			a.diag.erro("backup: %v", err)
		} else if b.Plano != nil {
			log.Printf("backup: plano recebido (%d pasta(s), %s, ligado: %v)", len(b.Plano.Pastas), b.Plano.Horario, b.Plano.Ligado)
		}
	}
	for _, c := range resp.Comandos {
		a.executarComando(c)
	}
}

// vigiarSinal: conexão leve e permanente com o Central; "checkin" = há comando urgente (acesso remoto)
func (a *Agente) vigiarSinal(ctx context.Context) {
	espera := 30 * time.Second
	for ctx.Err() == nil {
		ws, err := a.Cliente.WebSocket("/v1/sinal")
		if err == nil {
			espera = 30 * time.Second
			go func() { <-ctx.Done(); ws.Close() }()
			for {
				var m string
				if err := websocket.Message.Receive(ws, &m); err != nil {
					break
				}
				if m == "checkin" {
					select {
					case a.agora <- struct{}{}:
					default:
					}
				}
			}
			ws.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(variar(espera, 0.3)):
		}
		if espera < 10*time.Minute {
			espera *= 2
		}
	}
}

// vigiarBackup: confere o horário a cada minuto; o backup roda aqui mesmo (um de cada vez)
func (a *Agente) vigiarBackup(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !a.estaRemovida() && a.backup.Devido(time.Now()) {
				a.fazerBackup(ctx, "agendado", "")
			}
		}
	}
}

func (a *Agente) fazerBackup(ctx context.Context, origem, comando string) {
	log.Printf("backup (%s) iniciado", origem)
	r := a.backup.Executar(ctx, origem)
	log.Printf("backup: %s", r.Resumo())
	if !r.Sucesso {
		a.diag.erro("backup: %s", r.Erro)
	}
	a.tratarErro("resultado do backup", a.Cliente.Post("/v1/backup/resultado", r, nil))
	if comando != "" {
		a.responder(comando, r.Sucesso, r.Resumo())
	}
}

func (a *Agente) chave() (ed25519.PublicKey, error) {
	if a.ChaveComandos != nil {
		return a.ChaveComandos, nil
	}
	return comandos.ChavePublica()
}

// receberConteudo: confere, guarda e aplica o conteúdo novo; se algo falhar, segue com o anterior
func (a *Agente) receberConteudo(s conteudo.Assinado) {
	chave, err := a.chave()
	if err != nil {
		a.diag.erro("conteúdo: %v", err)
		return
	}
	c, err := conteudo.Verificar(s, chave)
	if err != nil {
		a.diag.erro("conteúdo recusado: %v", err)
		return
	}
	if c.Aviso != "" {
		a.diag.erro("conteúdo: parte descartada: %s", c.Aviso)
	}
	if !a.aplicarConteudo(c) {
		return
	}
	if err := conteudo.Guardar(a.Estado.Pasta, s); err != nil {
		a.diag.erro("conteúdo: não consegui guardar: %v", err)
	}
	log.Printf("conteúdo do Central aplicado (%d regra(s) do EDR, plano do firewall: %v)", len(c.EDR.Regras), c.Firewall != nil)
}

func (a *Agente) aplicarConteudo(c *conteudo.Conteudo) bool {
	ant := a.conteudo.Load()
	regras, err := conteudo.Aplicar(c)
	if err != nil {
		a.diag.erro("conteúdo: %v", err)
		return false
	}
	m := edr.NovoMotor(regras)
	_, ex := a.Estado.Excecoes()
	m.DefinirExcecoes(paresExcecoes(ex))
	a.motor.Store(m)
	a.conteudo.Store(c)
	if ant != nil && ant.EDR.Sysmon != c.EDR.Sysmon {
		a.sysmonJa.Store(true)
	}
	return true
}

func (a *Agente) atualizar(o atualizacao.Oferta) {
	// a hora guardada é a de parede (Round(0)): no Windows o relógio monotônico não anda com a
	// máquina suspensa, e um notebook ficaria dias sem tentar de novo
	if ate, ok := a.recusadas[o.Manifesto]; ok && time.Now().Round(0).Before(ate) {
		return
	}
	m, err := atualizacao.Aplicar(o, atualizacao.ChavePublica(), a.Versao, a.Exe, a.Cliente, a.Estado)
	if errors.Is(err, atualizacao.ErrReiniciar) {
		log.Printf("versão %s instalada; reiniciando o serviço", m.Versao)
		a.reiniciar = true
		return
	}
	if err != nil {
		espera := 6 * time.Hour
		if errors.Is(err, atualizacao.ErrTransitorio) {
			espera = 10 * time.Minute
		}
		a.recusadas[o.Manifesto] = time.Now().Round(0).Add(espera)
		a.diag.erro("atualização recusada: %v", err)
	}
}

// coletarAgora põe a(s) coleta(s) na fila e garante o envio mesmo sem mudança
func (a *Agente) coletarAgora(tipo string) {
	for t, c := range a.porTipo {
		if tipo != "" && t != tipo {
			continue
		}
		a.mu.Lock()
		a.forcar[t] = true
		a.mu.Unlock()
		select {
		case a.fila <- c:
		default:
		}
	}
}

func (a *Agente) executarComando(s comandos.Assinado) {
	chave := a.ChaveComandos
	if chave == nil {
		var err error
		if chave, err = comandos.ChavePublica(); err != nil {
			a.diag.erro("comandos: %v", err)
			return
		}
	}
	c, err := comandos.Verificar(s, chave, a.Estado.Estacao, time.Now(), a.Estado.ComandoVisto)
	if err != nil {
		a.diag.erro("comando recusado: %v", err)
		// c != nil só quando a assinatura conferiu: responde se é desta estação e não é repetição
		if c != nil && c.ID != "" && c.Estacao == a.Estado.Estacao && !errors.Is(err, comandos.ErrRepetido) {
			a.responder(c.ID, false, "recusado pelo agente: "+err.Error())
		}
		return
	}
	a.Estado.MarcarComando(c.ID)
	log.Printf("comando %s (%s) recebido", c.Tipo, c.ID)
	switch c.Tipo {
	case "remoto.iniciar":
		var p comandos.ParamsRemoto
		_ = json.Unmarshal(c.Params, &p)
		err := remoto.Lancar(a.Exe, a.Estado.Pasta, p.Sessao, p.Tecnico)
		a.responderErr(c.ID, "auxiliar aberto na sessão do usuário (aguardando o consentimento)", err)
	case "backup.executar":
		go a.fazerBackup(context.Background(), "manual", c.ID)
	case "backup.restaurar":
		var p comandos.ParamsRestaurar
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			r := a.backup.Restaurar(context.Background(), p.Snapshot, p.Caminhos)
			a.tratarErro("resultado da restauração", a.Cliente.Post("/v1/backup/resultado", r, nil))
			a.responder(c.ID, r.Sucesso, r.Resumo())
		}()
	case "coletar.agora":
		var p comandos.ParamsColetar
		_ = json.Unmarshal(c.Params, &p)
		a.coletarAgora(p.Tipo)
		a.responder(c.ID, true, "coleta agendada")
	case "defender.assinaturas":
		go func() {
			ok, saida := coleta.DefenderAtualizarAssinaturas(context.Background())
			a.responder(c.ID, ok, saida)
			a.coletarAgora("defender")
		}()
	case "defender.scan":
		var p comandos.ParamsScan
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ok, saida := coleta.DefenderScan(context.Background(), p.Tipo == "completo")
			a.responder(c.ID, ok, saida)
			a.coletarAgora("defender")
		}()
	case "programa.atualizar":
		var p comandos.ParamsPrograma
		_ = json.Unmarshal(c.Params, &p)
		if motivo := a.podeAtualizar(p.Item, p.Versao); motivo != "" {
			a.responder(c.ID, false, motivo)
			return
		}
		go func() {
			a.instalando.Lock() // um instalador por vez (o Windows Installer também só aceita um)
			defer a.instalando.Unlock()
			saida, err := instalador.Atualizar(context.Background(), p.Item, p.Versao, a.Estado.Pasta)
			if err != nil {
				a.responder(c.ID, false, err.Error())
			} else {
				a.responder(c.ID, true, saida)
			}
			a.coletarAgora("programas")
		}()
	case "edr.politica":
		var p comandos.ParamsEDR
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			a.instalando.Lock()
			defer a.instalando.Unlock()
			if !p.Ligado {
				a.Estado.DefinirEDR(false)
				saida, err := edr.DesativarSysmon(context.Background(), a.Estado.Pasta)
				a.responderErr(c.ID, "EDR desligado; "+saida, err)
				return
			}
			a.Estado.DefinirEDR(true) // as regras do log de Segurança/Sistema valem mesmo se o Sysmon falhar
			a.sysmonEm = time.Now()
			saida, err := edr.AtivarSysmon(context.Background(), a.Estado.Pasta)
			a.responderErr(c.ID, "EDR ligado; "+saida, err)
		}()
	case "firewall.consulta":
		var p coleta.Consulta
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			r, err := coleta.ExecutarConsulta(ctx, p)
			if err != nil {
				a.responder(c.ID, false, err.Error())
				return
			}
			// o resultado vai por rota própria (o resultado do comando é só texto curto)
			if err := a.Cliente.Post("/v1/consultas/"+c.ID, map[string]any{"resultado": r}, nil); err != nil {
				a.responder(c.ID, false, "enviar resultado: "+err.Error())
				return
			}
			a.responder(c.ID, true, "consulta concluída")
		}()
	case "firewall.isolar":
		var p comandos.ParamsIsolarIP
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			// a estação isolada continua falando com o Central (o agente dela recebe o "liberar")
			var lib []string
			if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", a.Cliente.Host()); err == nil {
				for _, ip := range ips {
					lib = append(lib, ip.String())
				}
			}
			saida, err := coleta.GravarLocal(ctx, "isolamentos", "POST", "", map[string]any{"ip": p.IP, "minutos": p.Minutos, "motivo": p.Motivo, "liberar": lib})
			a.responderErr(c.ID, "estação "+p.IP+" isolada no firewall; "+saida, err)
		}()
	case "firewall.liberar":
		var p comandos.ParamsLiberarIP
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			saida, err := coleta.GravarLocal(ctx, "isolamentos", "DELETE", "/"+p.IP, nil)
			a.responderErr(c.ID, "estação "+p.IP+" liberada no firewall; "+saida, err)
		}()
	case "firewall.identidades":
		var p comandos.ParamsIdentidades
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			saida, err := coleta.GravarLocal(ctx, "identidades", "POST", "", map[string]any{"itens": p.Itens})
			a.responderErr(c.ID, saida, err)
		}()
	case "estacao.consulta":
		var p coleta.ConsultaEstacao
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			r, err := coleta.ExecutarConsultaEstacao(ctx, p)
			if err != nil {
				a.responder(c.ID, false, err.Error())
				return
			}
			if err := a.Cliente.Post("/v1/consultas/"+c.ID, map[string]any{"resultado": r}, nil); err != nil {
				a.responder(c.ID, false, "enviar resultado: "+err.Error())
				return
			}
			a.responder(c.ID, true, "consulta concluída")
		}()
	case "correcao.aplicar":
		var p comandos.ParamsCorrecao
		_ = json.Unmarshal(c.Params, &p)
		go func() {
			ok, saida := coleta.AplicarCorrecao(context.Background(), a.Estado.Pasta, p.Correcao, p.Desfazer)
			a.responder(c.ID, ok, saida)
			a.coletarAgora("postura")
		}()
	case "processo.encerrar":
		var p comandos.ParamsEncerrar
		_ = json.Unmarshal(c.Params, &p)
		saida, err := edr.EncerrarProcesso(p.PID, p.Imagem)
		a.responderErr(c.ID, saida, err)
	case "estacao.isolar":
		// resolve o Central ANTES de bloquear a rede (depois não há DNS)
		var ips []string
		if lista, err := net.LookupIP(a.Cliente.Host()); err == nil {
			for _, ip := range lista {
				if ip.To4() != nil {
					ips = append(ips, ip.String())
				}
			}
		}
		saida, err := edr.Isolar(context.Background(), a.Estado.Pasta, ips)
		if err == nil {
			a.Cliente.FixarIPs(ips)
		}
		a.responderErr(c.ID, saida, err)
	case "estacao.liberar":
		saida, err := edr.Liberar(context.Background(), a.Estado.Pasta)
		a.Cliente.FixarIPs(nil)
		a.responderErr(c.ID, saida, err)
	case "usb.politica":
		var p comandos.ParamsUSB
		_ = json.Unmarshal(c.Params, &p)
		ok, saida := coleta.AplicarUSB(a.Estado.Pasta, p.Modo)
		a.responder(c.ID, ok, saida)
	case "windows.atualizar":
		go func() {
			a.instalando.Lock()
			defer a.instalando.Unlock()
			ok, saida := coleta.InstalarAtualizacoesWindows(context.Background())
			a.responder(c.ID, ok, saida)
			a.coletarAgora("atualizacoes")
			a.coletarAgora("postura")
		}()
	}
}

// podeAtualizar confere na última coleta de programas: instalado para a máquina e numa versão
// mais antiga que a pedida (nunca "atualiza" para trás nem reinstala a mesma)
func (a *Agente) podeAtualizar(item, versao string) string {
	it, ok := instalador.Catalogo[item]
	if !ok {
		return "item fora do catálogo"
	}
	a.mu.Lock()
	r, tem := a.ultimos["programas"]
	a.mu.Unlock()
	if !tem {
		return "lista de programas ainda não coletada; tente de novo em alguns minutos"
	}
	progs, _ := r.dados.([]coleta.Programa)
	achou := false
	for _, p := range progs {
		if !it.Padrao.MatchString(p.Nome) {
			continue
		}
		if p.Escopo != "" && p.Escopo != "maquina" {
			continue // instalação por usuário: não mexe
		}
		achou = true
		if compararVersoes(p.Versao, versao) >= 0 {
			return fmt.Sprintf("já está na versão %s (pedida: %s)", p.Versao, versao)
		}
	}
	if !achou {
		return "programa não está instalado para a máquina toda (só por usuário, ou não instalado)"
	}
	return ""
}

func compararVersoes(a, b string) int {
	na, nb := numeros(a), numeros(b)
	for i := 0; i < len(na) || i < len(nb); i++ {
		var x, y int
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func numeros(v string) []int {
	var r []int
	n, em := 0, false
	for _, ch := range v {
		if ch >= '0' && ch <= '9' {
			n, em = n*10+int(ch-'0'), true
		} else if em {
			r, n, em = append(r, n), 0, false
		}
	}
	if em {
		r = append(r, n)
	}
	return r
}

func (a *Agente) responderErr(id, saida string, err error) {
	if err != nil {
		a.responder(id, false, err.Error())
		return
	}
	a.responder(id, true, saida)
}

func (a *Agente) responder(id string, ok bool, saida string) {
	if len(saida) > 3900 {
		saida = saida[:3900]
	}
	err := a.Cliente.Post("/v1/comandos/"+id+"/resultado", map[string]any{"sucesso": ok, "resultado": saida}, nil)
	a.tratarErro("resultado do comando", err)
}

// vigiarEventos lê o log do Defender a cada 30 s e manda o que for novo; uma detecção dispara a
// coleta do Defender na hora (não espera os 15 min)
func (a *Agente) vigiarEventos(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.vigiarCanal("usb", coleta.EventosUSB)
		a.vigiarEDR()
		evs, maior, err := coleta.Eventos(a.Estado.UltimoEvento, !a.Estado.EventosIniciados)
		if err != nil {
			a.diag.erro("eventos: %v", err)
			continue
		}
		if len(evs) == 0 {
			if !a.Estado.EventosIniciados {
				a.Estado.MarcarEventos(maior)
			}
			continue
		}
		if a.tratarErro("envio de eventos", a.Cliente.Post("/v1/eventos", map[string]any{"eventos": evs}, nil)) {
			continue
		}
		a.Estado.MarcarEventos(maior)
		for _, e := range evs {
			if e.EventoID == 1116 || e.EventoID == 1117 || e.EventoID == 5001 {
				log.Printf("evento de segurança %d: coletando o Defender agora", e.EventoID)
				a.coletarAgora("defender")
				break
			}
		}
	}
}

// vigiarCanal envia os eventos novos de um canal extra (usb, edr…); na 1ª vez, os dos últimos 7 dias
func (a *Agente) vigiarCanal(nome string, ler func(uint64, bool) ([]coleta.Evento, uint64, error)) {
	desde, iniciado := a.Estado.Canal(nome)
	evs, maior, err := ler(desde, !iniciado)
	if err != nil {
		a.diag.erro("eventos %s: %v", nome, err)
		return
	}
	if len(evs) == 0 {
		if maior != desde || !iniciado {
			a.Estado.MarcarCanal(nome, maior)
		}
		return
	}
	for i := 0; i < len(evs); i += 200 {
		fim := min(i+200, len(evs))
		if a.tratarErro("envio de eventos "+nome, a.Cliente.Post("/v1/eventos", map[string]any{"eventos": evs[i:fim]}, nil)) {
			return
		}
	}
	a.Estado.MarcarCanal(nome, maior)
}

// vigiarEDR: com o EDR ligado, avalia as regras nos eventos novos do Sysmon, Security e System e
// manda só os alertas. Confere o Sysmon a cada 6 h (instala se sumiu; atualiza a configuração).
func (a *Agente) vigiarEDR() {
	motor := a.motor.Load()
	if motor == nil || !a.Estado.EDRLigado() || runtime.GOOS != "windows" {
		return
	}
	if (time.Since(a.sysmonEm) > 6*time.Hour || a.sysmonJa.Load()) && a.instalando.TryLock() {
		a.sysmonEm = time.Now()
		a.sysmonJa.Store(false)
		go func() {
			defer a.instalando.Unlock()
			if edr.SituacaoSysmon(a.Estado.Pasta) == "ausente" || edr.ConfigDesatualizada(a.Estado.Pasta) {
				if msg, err := edr.AtivarSysmon(context.Background(), a.Estado.Pasta); err != nil {
					a.diag.erro("sysmon: %v", err)
				} else {
					log.Printf("sysmon: %s", msg)
				}
			}
		}()
	}
	for i, canal := range edr.Canais {
		nome := "edr:" + canal
		desde, iniciado := a.Estado.Canal(nome)
		if !iniciado { // começa de agora: o histórico não passou pelas regras
			a.Estado.MarcarCanal(nome, coleta.UltimoRegistro(canal))
			continue
		}
		agora := time.Now()
		evs, maior, err := coleta.LerCanal(canal, "edr", motor.ConsultaIDs(canal), desde, false, nil, func(ev *coleta.Evento) bool {
			if canal == "Security" && ev.EventoID == 4625 {
				if x := a.falhas.Registrar(ev.Dados, agora); x != nil {
					ev.Dados = x
					ev.Registro = uint64(i)<<48 | ev.Registro
					return true
				}
				return false
			}
			alerta := motor.Avaliar(canal, ev.EventoID, ev.Dados, agora)
			if alerta == nil {
				return false
			}
			ev.Dados = alerta
			ev.Registro = uint64(i)<<48 | ev.Registro // canais diferentes não colidem no Central
			return true
		})
		if err != nil {
			a.diag.erro("edr %s: %v", canal, err)
			continue
		}
		enviado := true
		for j := 0; j < len(evs); j += 200 {
			if a.tratarErro("envio de alertas do EDR", a.Cliente.Post("/v1/eventos", map[string]any{"eventos": evs[j:min(j+200, len(evs))]}, nil)) {
				enviado = false
				break
			}
		}
		if enviado && maior != desde {
			a.Estado.MarcarCanal(nome, maior)
		}
		for _, e := range evs {
			log.Printf("EDR: %s (%s)", e.Dados["titulo"], e.Dados["nivel"])
		}
	}
}

// vigiarIscas: com o EDR ligado, mantém os arquivos-isca e confere a cada 5 s (hash completo a cada
// minuto). Isca mexida = alerta crítico (o Central isola a estação se a empresa pediu isolamento
// automático). EDR desligado = iscas removidas.
func (a *Agente) vigiarIscas(ctx context.Context) {
	if runtime.GOOS != "windows" {
		return
	}
	plantadas := edr.CarregarIscas(a.Estado.Pasta)
	var cfgAtual string
	var plantioEm, ultimaMexida time.Time
	var pendentes []coleta.Evento
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c := a.conteudo.Load()
		if !a.Estado.EDRLigado() || c == nil || c.EDR.Iscas == nil {
			if len(plantadas) > 0 {
				edr.RemoverIscas(plantadas)
				plantadas, cfgAtual = nil, ""
				_ = edr.GuardarIscas(a.Estado.Pasta, nil)
				edr.DefinirNomesIscas(nil)
				log.Printf("iscas: removidas (EDR desligado)")
			}
			continue
		}
		cfg, _ := json.Marshal(c.EDR.Iscas)
		if string(cfg) != cfgAtual || time.Since(plantioEm) > 30*time.Minute {
			novas, erros := edr.PlantarIscas(c.EDR.Iscas, plantadas)
			for i, err := range erros {
				if i < 3 {
					a.diag.erro("%v", err)
				}
			}
			if len(novas) != len(plantadas) || string(cfg) != cfgAtual {
				log.Printf("iscas: %d arquivo(s) vigiado(s)", len(novas))
			}
			plantadas, cfgAtual, plantioEm = novas, string(cfg), time.Now()
			_ = edr.GuardarIscas(a.Estado.Pasta, plantadas)
			edr.DefinirNomesIscas(edr.NomesIscas(plantadas)) // nomes desta máquina na configuração do Sysmon
		}
		if ms := edr.ConferirIscas(plantadas, n%12 == 0); len(ms) > 0 {
			mexidas := map[string]bool{}
			// uma isca só, sem outra mexida nos últimos 10 min: candidata a ação manual
			sozinha := len(ms) == 1 && time.Since(ultimaMexida) > 10*time.Minute
			ultimaMexida = time.Now()
			for i, m := range ms {
				mexidas[m.Isca.Caminho] = true
				d := edr.AlertaIsca(m)
				// quem mexeu: o Sysmon registra a criação de arquivo com o nome da isca (cópia criptografada)
				base := strings.TrimSuffix(filepath.Base(m.Isca.Caminho), filepath.Ext(m.Isca.Caminho))
				copia := coleta.EventoRecenteCom(edr.CanalSysmon, "EventID=11", "TargetFilename", base, a.Exe, 10*time.Minute)
				if copia != nil {
					for _, k := range []string{"Image", "User", "ProcessId"} {
						if copia[k] != "" {
							d[k] = copia[k]
						}
					}
				}
				if m.Acao == "apagado" && copia == nil {
					// Explorer: Delete manda para a Lixeira; Shift+Delete apaga (Sysmon, evento 26)
					if u, ok := edr.NaLixeira(m.Isca.Caminho); ok && sozinha {
						d = edr.AlertaIscaManual(m, "movido para a Lixeira", u, "")
					} else if p := coleta.EventoRecenteCom(edr.CanalSysmon, "EventID=26", "TargetFilename", filepath.Base(m.Isca.Caminho), a.Exe, 10*time.Minute); p != nil {
						if sozinha && strings.HasSuffix(strings.ToLower(p["Image"]), `\explorer.exe`) {
							d = edr.AlertaIscaManual(m, "apagado pelo Explorer", p["User"], p["Image"])
						} else {
							for _, k := range []string{"Image", "User", "ProcessId"} {
								if p[k] != "" {
									d[k] = p[k]
								}
							}
						}
					} else if ok {
						d["como"], d["User"] = "movido para a Lixeira", u
					}
				}
				agora := time.Now()
				pendentes = append(pendentes, coleta.Evento{Origem: "edr", Registro: 7<<48 | uint64(agora.UnixMilli()+int64(i))&(1<<48-1),
					Em: agora.Format(time.RFC3339), Dados: d})
				log.Printf("EDR: isca %s %s", m.Isca.Caminho, m.Acao)
			}
			var resto []edr.Isca
			for _, i := range plantadas {
				if !mexidas[i.Caminho] {
					resto = append(resto, i)
				}
			}
			plantadas = resto // a mexida sai da lista (não alerta de novo); a apagada é recriada no próximo plantio
			_ = edr.GuardarIscas(a.Estado.Pasta, plantadas)
		}
		if len(pendentes) > 0 && !a.tratarErro("envio de alerta de isca", a.Cliente.Post("/v1/eventos", map[string]any{"eventos": pendentes}, nil)) {
			pendentes = nil
		}
	}
}

func paresExcecoes(l []estado.ExcecaoEDR) [][2]string {
	r := make([][2]string, 0, len(l))
	for _, x := range l {
		r = append(r, [2]string{x.Regra, x.Programa})
	}
	return r
}

// usuarioLogado com tempo máximo: uma consulta presa ao Windows não pode travar o check-in
func usuarioLogado() string {
	r := make(chan string, 1)
	go func() {
		defer func() { _ = recover() }()
		r <- coleta.UsuarioLogado()
	}()
	select {
	case u := <-r:
		return u
	case <-time.After(10 * time.Second):
		return ""
	}
}

func (a *Agente) renovar() {
	k, csr, err := estado.NovaChaveECSR()
	if err != nil {
		a.diag.erro("renovação: %v", err)
		return
	}
	var resp struct{ Certificado string }
	if a.tratarErro("renovação", a.Cliente.Post("/v1/renovar", map[string]string{"csr": string(csr)}, &resp)) {
		return
	}
	if err := a.Estado.GuardarCredencial(k, []byte(resp.Certificado)); err != nil {
		a.diag.erro("renovação: não consegui gravar o certificado novo: %v", err)
		return
	}
	cred, err := a.Estado.Credencial()
	if err != nil {
		a.diag.erro("renovação: %v", err)
		return
	}
	a.Cliente.TrocarCertificado(cred)
	log.Printf("certificado renovado; válido até %s", cred.Leaf.NotAfter.Format("02/01/2006"))
}

// tratarErro registra e devolve true se houve erro
func (a *Agente) tratarErro(oque string, err error) bool {
	if err == nil {
		return false
	}
	var e *cliente.ErroHTTP
	if errors.As(err, &e) && e.Codigo == "estacao_removida" {
		a.mu.Lock()
		a.removida = true
		a.mu.Unlock()
	}
	a.diag.erro("%s: %v", oque, err)
	return true
}
