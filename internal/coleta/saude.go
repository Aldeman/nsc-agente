package coleta

// Saúde do hardware: FATOS (desgaste, capacidade da bateria, erros no log); o Central decide o que é
// problema. Coleta de hora em hora.

type SaudeDisco struct {
	Nome           string `json:"nome"`
	Tipo           string `json:"tipo,omitempty"` // ssd | hdd
	Barramento     string `json:"barramento,omitempty"`
	TamanhoBytes   uint64 `json:"tamanhoBytes,omitempty"`
	Situacao       string `json:"situacao,omitempty"` // saudavel | alerta | falhando
	FalhaPrevista  *bool  `json:"falhaPrevista,omitempty"`
	DesgastePct    *int64 `json:"desgastePct,omitempty"`
	Temperatura    *int64 `json:"temperatura,omitempty"`
	TemperaturaMax *int64 `json:"temperaturaMax,omitempty"`
	HorasLigado    *int64 `json:"horasLigado,omitempty"`
	ErrosLeitura   *int64 `json:"errosLeitura,omitempty"`
	ErrosEscrita   *int64 `json:"errosEscrita,omitempty"`
}

type SaudeBateria struct {
	Nome              string `json:"nome,omitempty"`
	CapacidadeProjeto int64  `json:"capacidadeProjeto"`
	CapacidadeAtual   int64  `json:"capacidadeAtual"`
	Ciclos            *int64 `json:"ciclos,omitempty"`
}

// Saude.Log: contagens dos últimos 7 dias no log do sistema (nil = não foi possível ler)
type Saude struct {
	Discos   []SaudeDisco   `json:"discos"`
	Volumes  []Disco        `json:"volumes"`
	Baterias []SaudeBateria `json:"baterias"`
	Log      map[string]int `json:"log,omitempty"`
	Avisos   []string       `json:"avisos,omitempty"`
}
