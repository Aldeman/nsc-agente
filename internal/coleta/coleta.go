// Pacote coleta: o que o agente observa na máquina. Cada coleta vira JSON; o hash (SHA-256 do JSON)
// decide se precisa ir ao Central. O agente só coleta FATOS; quem julga gravidade é o Central.
package coleta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// PastaAgente: pasta de dados do agente, preenchida pelo main (no firewall, a chave da API local fica
// em <pasta>/firewall-token, que só root lê)
var PastaAgente string

type Coletor struct {
	Tipo      string
	Intervalo time.Duration
	Coletar   func(context.Context) (any, error)
	// TempoMax: 0 = padrão do laço (3 min); a busca do Windows Update leva mais
	TempoMax time.Duration
}

// Coletores devolve os coletores do sistema operacional atual.
func Coletores() []Coletor {
	return append([]Coletor{
		{Tipo: "inventario", Intervalo: 6 * time.Hour, Coletar: inventario},
		{Tipo: "programas", Intervalo: 6 * time.Hour, Coletar: programas},
		{Tipo: "postura", Intervalo: time.Hour, Coletar: postura},
		{Tipo: "recursos", Intervalo: 5 * time.Minute, Coletar: recursos},
	}, coletoresSO()...)
}

// Hash do JSON (encoding/json ordena as chaves de mapa e segue a ordem dos campos de struct).
func Hash(v any) (string, []byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", nil, err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), b, nil
}

// ── formatos compartilhados (espelham server/coletas.ts) ──

type SO struct {
	Familia        string `json:"familia"`
	Nome           string `json:"nome"`
	Edicao         string `json:"edicao,omitempty"`
	Versao         string `json:"versao,omitempty"`
	VersaoExibicao string `json:"versaoExibicao,omitempty"`
	Build          string `json:"build,omitempty"`
	Arquitetura    string `json:"arquitetura,omitempty"`
	InstaladoEm    string `json:"instaladoEm,omitempty"`
}

type Hardware struct {
	Fabricante   string `json:"fabricante,omitempty"`
	Modelo       string `json:"modelo,omitempty"`
	Serie        string `json:"serie,omitempty"`
	CPU          string `json:"cpu,omitempty"`
	Nucleos      int    `json:"nucleos,omitempty"`
	MemoriaBytes uint64 `json:"memoriaBytes,omitempty"`
	Notebook     bool   `json:"notebook"`
}

type Disco struct {
	Unidade         string `json:"unidade"`
	TotalBytes      uint64 `json:"totalBytes"`
	LivreBytes      uint64 `json:"livreBytes"`
	SistemaArquivos string `json:"sistemaArquivos,omitempty"`
}

type Interface struct {
	Nome    string   `json:"nome"`
	MAC     string   `json:"mac,omitempty"`
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
	Gateway []string `json:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty"`
	DHCP    *bool    `json:"dhcp,omitempty"`
}

type Inventario struct {
	Hostname   string      `json:"hostname"`
	Dominio    string      `json:"dominio,omitempty"`
	SO         SO          `json:"so"`
	Hardware   Hardware    `json:"hardware"`
	Discos     []Disco     `json:"discos"`
	Rede       []Interface `json:"rede"`
	UltimoBoot string      `json:"ultimoBoot,omitempty"`
}

type Programa struct {
	Nome        string `json:"nome"`
	Versao      string `json:"versao,omitempty"`
	Fabricante  string `json:"fabricante,omitempty"`
	Escopo      string `json:"escopo,omitempty"`
	InstaladoEm string `json:"instaladoEm,omitempty"`
}

// Identidade usada na ativação para reconhecer reinstalação e clone.
type Identidade struct {
	Hostname    string
	SOFamilia   string
	MachineGuid string
	UUIDPlaca   string
}

func limitar(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
