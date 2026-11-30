// nsc-agente — agente de estações do NSControl Central.
//
//	nsc-agente instalar <CÓDIGO>   ativa (se preciso) e instala como serviço (administrador/root)
//	nsc-agente ativar <CÓDIGO>     só ativa a estação
//	nsc-agente executar            roda o laço (é o que o serviço chama)
//	nsc-agente coletar [tipo]      mostra o que seria enviado, sem enviar (diagnóstico)
//	nsc-agente status              estado local
//	nsc-agente desinstalar         remove o serviço e os dados locais
//
// Opções: --central URL (padrão https://agentes.nscontrol.com.br), --dados PASTA.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nscontrol.com.br/agente/internal/ajuda"
	"nscontrol.com.br/agente/internal/atualizacao"
	"nscontrol.com.br/agente/internal/cliente"
	"nscontrol.com.br/agente/internal/coleta"
	"nscontrol.com.br/agente/internal/comandos"
	"nscontrol.com.br/agente/internal/conteudo"
	"nscontrol.com.br/agente/internal/edr"
	"nscontrol.com.br/agente/internal/estado"
	"nscontrol.com.br/agente/internal/laco"
	"nscontrol.com.br/agente/internal/registro"
	"nscontrol.com.br/agente/internal/remoto"
	"nscontrol.com.br/agente/internal/servico"
)

var versao = "dev" // -ldflags "-X main.versao=…"

func main() {
	fs := flag.NewFlagSet("nsc-agente", flag.ExitOnError)
	central := fs.String("central", "", "endereço da API dos agentes")
	pasta := fs.String("dados", estado.PastaPadrao, "pasta de dados do agente")
	args := os.Args[1:]
	cmd := "executar"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	// opções em qualquer posição: "instalar CÓDIGO --dados X" e "instalar --dados X CÓDIGO"
	var posicionais []string
	for {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		posicionais = append(posicionais, fs.Arg(0))
		args = fs.Args()[1:]
	}
	// "--dados X coletar": a opção veio antes do comando (sem isto, rodava o agente inteiro em vez de "coletar")
	if cmd == "executar" && len(posicionais) > 0 {
		cmd, posicionais = posicionais[0], posicionais[1:]
	}

	if servico.ComoServico() {
		// como serviço não há terminal: tudo, inclusive erro de inicialização, vai para o agente.log
		cmd = "executar"
		if err := os.MkdirAll(*pasta, 0o700); err == nil {
			registro.Configurar(*pasta, false)
		}
		log.Printf("serviço iniciando (versão %s)", versao)
	}
	if err := rodar(cmd, posicionais, *central, *pasta); err != nil {
		log.Printf("erro: %v", err)
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func rodar(cmd string, args []string, central, pasta string) error {
	coleta.PastaAgente = pasta
	if cmd == "coletar" || cmd == "consultar" {
		// diagnóstico: usa o plano do firewall que o serviço recebeu do Central
		if chave, err := comandos.ChavePublica(); err == nil {
			if c, err := conteudo.Carregar(pasta, chave); err == nil {
				_, _ = conteudo.Aplicar(c)
			}
		}
	}
	switch cmd {
	case "versao":
		fmt.Println(versao)
		return nil
	case "coletar":
		return coletarLocal(args)
	case "consultar":
		// diagnóstico no próprio firewall (root): nsc-agente consultar ip 192.168.0.10 24 [proxy,ids,conexoes,dhcp]
		if len(args) < 3 {
			return errors.New("uso: consultar <ip|mac|dominio|usuario> <termo> <horas> [tipos separados por vírgula]")
		}
		horas, _ := strconv.Atoi(args[2])
		tipos := []string{"proxy", "ids", "conexoes", "dhcp"}
		if len(args) > 3 {
			tipos = strings.Split(args[3], ",")
		}
		ate := time.Now().UTC().Truncate(time.Second)
		c := coleta.Consulta{Tipos: tipos, Campo: args[0], Termo: args[1], Desde: ate.Add(-time.Duration(horas) * time.Hour).Format(time.RFC3339), Ate: ate.Format(time.RFC3339), Limite: 20}
		r, err := coleta.ExecutarConsulta(context.Background(), c)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
		return nil
	case "liberar-isolamento":
		// emergência, no próprio computador (como administrador): desfaz o isolamento sem o Central
		msg, err := edr.Liberar(context.Background(), pasta)
		if err == nil {
			fmt.Println(msg)
		}
		return err
	case "desinstalar":
		if err := servico.Desinstalar(); err != nil {
			return err
		}
		edr.RemoverIscas(edr.CarregarIscas(pasta)) // arquivos-isca intactos nas pastas dos usuários
		ajuda.RemoverAtalho()
		return os.RemoveAll(pasta)
	}

	est, err := estado.Abrir(pasta)
	if err != nil {
		return fmt.Errorf("pasta de dados %s: %w", pasta, err)
	}
	if central == "" {
		central = est.Central
	}
	if central == "" {
		central = cliente.CentralPadrao
	}

	switch cmd {
	case "ativar", "instalar":
		if len(args) < 1 && !est.Ativado() {
			return errors.New("informe o código de ativação")
		}
		if len(args) >= 1 {
			fmt.Println("O nsc-agente envia ao Central da empresa o inventário, a postura de segurança e os eventos")
			fmt.Println("de segurança desta máquina. Política de privacidade e como parar o envio:")
			fmt.Println("  https://github.com/Aldeman/nsc-agente/blob/main/PRIVACIDADE.md")
			if err := ativar(est, central, args[0]); err != nil {
				return err
			}
		}
		if cmd == "instalar" {
			if err := servico.Instalar(); err != nil {
				return fmt.Errorf("instalar o serviço: %w", err)
			}
			fmt.Println("serviço instalado e iniciado.")
		}
		return nil
	case "status":
		fmt.Printf("versão:   %s\ncentral:  %s\nestação:  %s\nativado:  %v\nenviado:  %v\n", versao, central, est.Estacao, est.Ativado(), est.Enviado)
		if c, err := est.Credencial(); err == nil {
			fmt.Printf("certificado válido até %s\n", c.Leaf.NotAfter.Format("02/01/2006"))
		}
		return nil
	case "remoto":
		// auxiliar do acesso remoto, aberto pelo serviço na sessão do usuário: remoto <sessão> <técnico>
		if len(args) != 2 {
			return errors.New("uso: remoto <sessão> <técnico>")
		}
		if f, err := os.OpenFile(filepath.Join(pasta, "remoto.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			log.SetOutput(f)
			defer f.Close()
		}
		cred, err := est.Credencial()
		if err != nil {
			return err
		}
		cli, err := cliente.Novo(central, cred)
		if err != nil {
			return err
		}
		log.Printf("acesso remoto %s (%s) iniciando", args[0], args[1])
		err = remoto.ExecutarAuxiliar(cli.WebSocket, args[0], args[1])
		log.Printf("acesso remoto %s terminou: %v", args[0], err)
		return err
	case "executar":
		if !servico.ComoServico() {
			registro.Configurar(pasta, true)
		}
		if !est.Ativado() {
			return errors.New("estação não ativada: rode 'nsc-agente instalar <CÓDIGO>'")
		}
		exe, _ := os.Executable()
		// antes de tudo: se esta versão nova não está conseguindo subir, volta para a anterior
		if reverteu, err := atualizacao.AoIniciar(est, versao, exe); err != nil {
			log.Printf("verificação de atualização: %v", err)
		} else if reverteu {
			log.Printf("versão %s não confirmou; voltei para a anterior", versao)
			return atualizacao.ErrReiniciar
		}
		cred, err := est.Credencial()
		if err != nil {
			return err
		}
		cli, err := cliente.Novo(central, cred)
		if err != nil {
			return err
		}
		ag := &laco.Agente{Versao: versao, Estado: est, Cliente: cli, Exe: exe}
		if servico.ComoServico() {
			return servico.Rodar(ag.Executar)
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return ag.Executar(ctx)
	}
	return fmt.Errorf("comando desconhecido: %s", cmd)
}

func ativar(est *estado.Estado, central, codigo string) error {
	cli, err := cliente.Novo(central, nil)
	if err != nil {
		return err
	}
	k, csr, err := estado.NovaChaveECSR()
	if err != nil {
		return err
	}
	id := coleta.Identificar()
	var resp struct {
		EstacaoID   string `json:"estacaoId"`
		Certificado string `json:"certificado"`
		Situacao    string `json:"situacao"`
	}
	err = cli.Post("/v1/ativar", map[string]any{
		"codigo": codigo, "csr": string(csr), "agenteVersao": versao,
		"maquina": map[string]string{"hostname": id.Hostname, "soFamilia": id.SOFamilia, "machineGuid": id.MachineGuid, "uuidPlaca": id.UUIDPlaca},
	}, &resp)
	if err != nil {
		var e *cliente.ErroHTTP
		if errors.As(err, &e) {
			return fmt.Errorf("ativação recusada: %s", e.Mensagem)
		}
		return fmt.Errorf("não consegui falar com o Central (%s): %w", central, err)
	}
	if err := est.GuardarCredencial(k, []byte(resp.Certificado)); err != nil {
		return err
	}
	est.Central, est.Estacao, est.Enviado = central, resp.EstacaoID, map[string]string{}
	if err := est.Salvar(); err != nil {
		return err
	}
	fmt.Printf("estação ativada (%s): %s\n", resp.Situacao, resp.EstacaoID)
	return nil
}

func coletarLocal(args []string) error {
	saida := map[string]any{}
	for _, c := range coleta.Coletores() {
		if len(args) > 0 && args[0] != c.Tipo {
			continue
		}
		d, err := c.Coletar(context.Background())
		if err != nil {
			saida[c.Tipo] = map[string]string{"erro": err.Error()}
			continue
		}
		saida[c.Tipo] = d
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(saida)
}
