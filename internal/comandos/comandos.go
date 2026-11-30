// Pacote comandos: ações pedidas pelo Central. Só roda o que está NESTA lista, compilada no
// agente, com parâmetros validados de forma estrita — não existe "executar comando/script".
// Cada comando vem assinado (Ed25519) pelo Central, é para esta estação, tem prazo e roda uma vez.
package comandos

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"nscontrol.com.br/agente/internal/coleta"
	"regexp"
	"time"
)

//go:embed chave-publica.pem
var chavePEM []byte

// ErrRepetido: o comando já rodou aqui (não se responde de novo ao Central)
var ErrRepetido = errors.New("comando repetido")

// tolerância para relógio adiantado/atrasado da estação
const folgaRelogio = 10 * time.Minute

type Assinado struct {
	Comando    string `json:"comando"`
	Assinatura string `json:"assinatura"`
}

type Comando struct {
	ID      string          `json:"id"`
	Estacao string          `json:"estacao"`
	Tipo    string          `json:"tipo"`
	Params  json.RawMessage `json:"params"`
	Emitido string          `json:"emitido"`
	Expira  string          `json:"expira"`
}

type ParamsColetar struct {
	Tipo string `json:"tipo,omitempty"`
}

type ParamsScan struct {
	Tipo string `json:"tipo"`
}

type ParamsEDR struct {
	Ligado bool `json:"ligado"`
}

type ParamsEncerrar struct {
	PID    int    `json:"pid"`
	Imagem string `json:"imagem"`
}

// caminho absoluto do Windows (C:\...) sem nada estranho
var reImagem = regexp.MustCompile(`^[A-Za-z]:\\[^<>"|?*\x00-\x1f]{1,1000}$`)

// firewall.isolar / firewall.liberar / firewall.identidades (só no conector de firewall)
type ParamsIsolarIP struct {
	IP      string `json:"ip"`
	Minutos int    `json:"minutos"`
	Motivo  string `json:"motivo"`
}

type ParamsLiberarIP struct {
	IP string `json:"ip"`
}

type ParamsIdentidades struct {
	Itens []coleta.IdentidadeIP `json:"itens"`
}

var reMotivo = regexp.MustCompile(`^[^\x00-\x1f]{0,200}$`)

type ParamsCorrecao struct {
	Correcao string `json:"correcao"`
	Desfazer bool   `json:"desfazer"`
}

// correções conhecidas (espelha coleta.Correcoes; preenchido pelo laço)
var ItensCorrecao = map[string]bool{}

type ParamsUSB struct {
	Modo string `json:"modo"`
}

type ParamsPrograma struct {
	Item   string `json:"item"`
	Versao string `json:"versao"`
}

// backup.restaurar: versão do restic e caminhos dentro dela (o agente escolhe a pasta de destino)
type ParamsRestaurar struct {
	Snapshot string   `json:"snapshot"`
	Caminhos []string `json:"caminhos"`
}

// remoto.iniciar: sessão aberta no Central e quem pede (aparece para o usuário da estação)
type ParamsRemoto struct {
	Sessao  string `json:"sessao"`
	Tecnico string `json:"tecnico"`
}

var reSessao = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var reTecnico = regexp.MustCompile(`^[^\x00-\x1f]{1,120}$`)

var reSnapshot = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
var reCaminhoBackup = regexp.MustCompile(`^/[^\x00-\x1f]{0,999}$`)

// itens que o agente sabe atualizar (espelha instalador.Catalogo; validado lá também)
var ItensPrograma = map[string]bool{}

var reVersao = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]{0,48}$`)

var tiposColeta = map[string]bool{"": true, "inventario": true, "programas": true, "postura": true, "defender": true, "atualizacoes": true, "saude": true, "firewall": true, "firewall_horas": true}

func ChavePublica() (ed25519.PublicKey, error) {
	b, _ := pem.Decode(chavePEM)
	if b == nil {
		return nil, fmt.Errorf("chave de comandos embutida ilegível")
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("chave de comandos não é Ed25519")
	}
	return pub, nil
}

func estrito(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// Verificar devolve o comando só se tudo conferir; jaVisto informa se o id já rodou aqui.
func Verificar(a Assinado, chave ed25519.PublicKey, estacao string, agora time.Time, jaVisto func(string) bool) (*Comando, error) {
	corpo, err := base64.StdEncoding.DecodeString(a.Comando)
	if err != nil {
		return nil, fmt.Errorf("comando ilegível")
	}
	sig, err := base64.StdEncoding.DecodeString(a.Assinatura)
	if err != nil || !ed25519.Verify(chave, corpo, sig) {
		return nil, fmt.Errorf("assinatura do comando inválida")
	}
	var c Comando
	if err := json.Unmarshal(corpo, &c); err != nil {
		return nil, fmt.Errorf("comando inválido")
	}
	if c.Estacao != estacao {
		return &c, fmt.Errorf("comando para outra estação")
	}
	exp, err := time.Parse(time.RFC3339, c.Expira)
	if err != nil || agora.After(exp.Add(folgaRelogio)) {
		return &c, fmt.Errorf("comando expirado")
	}
	if jaVisto(c.ID) {
		return &c, ErrRepetido
	}
	switch c.Tipo {
	case "coletar.agora":
		var p ParamsColetar
		if err := estrito(c.Params, &p); err != nil || !tiposColeta[p.Tipo] {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "defender.assinaturas":
		var p struct{}
		if err := estrito(c.Params, &p); err != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "defender.scan":
		var p ParamsScan
		if err := estrito(c.Params, &p); err != nil || (p.Tipo != "rapido" && p.Tipo != "completo") {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "programa.atualizar":
		var p ParamsPrograma
		if err := estrito(c.Params, &p); err != nil || !ItensPrograma[p.Item] || !reVersao.MatchString(p.Versao) {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "windows.atualizar":
		var p struct{}
		if err := estrito(c.Params, &p); err != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "edr.politica":
		var p ParamsEDR
		if err := estrito(c.Params, &p); err != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "processo.encerrar":
		var p ParamsEncerrar
		if err := estrito(c.Params, &p); err != nil || p.PID <= 4 || !reImagem.MatchString(p.Imagem) {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "estacao.isolar", "estacao.liberar":
		var p struct{}
		if err := estrito(c.Params, &p); err != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "firewall.consulta":
		var p coleta.Consulta
		if err := estrito(c.Params, &p); err != nil || p.Validar() != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "estacao.consulta":
		var p coleta.ConsultaEstacao
		if err := estrito(c.Params, &p); err != nil || p.Validar() != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "firewall.isolar":
		var p ParamsIsolarIP
		if err := estrito(c.Params, &p); err != nil || !coleta.IPPrivado(p.IP) || p.Minutos < 5 || p.Minutos > 7*24*60 || !reMotivo.MatchString(p.Motivo) {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "firewall.liberar":
		var p ParamsLiberarIP
		if err := estrito(c.Params, &p); err != nil || !coleta.IPPrivado(p.IP) {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "firewall.identidades":
		var p ParamsIdentidades
		if err := estrito(c.Params, &p); err != nil || coleta.ValidarIdentidades(p.Itens) != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "correcao.aplicar":
		var p ParamsCorrecao
		if err := estrito(c.Params, &p); err != nil || !ItensCorrecao[p.Correcao] {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "usb.politica":
		var p ParamsUSB
		if err := estrito(c.Params, &p); err != nil || (p.Modo != "liberado" && p.Modo != "leitura" && p.Modo != "bloqueado") {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "remoto.iniciar":
		var p ParamsRemoto
		if err := estrito(c.Params, &p); err != nil || !reSessao.MatchString(p.Sessao) || !reTecnico.MatchString(p.Tecnico) {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "backup.executar":
		var p struct{}
		if err := estrito(c.Params, &p); err != nil {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	case "backup.restaurar":
		var p ParamsRestaurar
		ok := estrito(c.Params, &p) == nil && reSnapshot.MatchString(p.Snapshot) && len(p.Caminhos) >= 1 && len(p.Caminhos) <= 50
		for _, x := range p.Caminhos {
			ok = ok && reCaminhoBackup.MatchString(x)
		}
		if !ok {
			return &c, fmt.Errorf("parâmetros inválidos para %s", c.Tipo)
		}
	default:
		return &c, fmt.Errorf("tipo de comando desconhecido: %q", c.Tipo)
	}
	return &c, nil
}
