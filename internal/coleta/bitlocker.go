package coleta

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Chave de recuperação do BitLocker (senha numérica de 48 dígitos) de cada volume: vai para o
// Central, que guarda cifrada e só mostra a quem pode, com registro na auditoria.

type ChaveBitLocker struct {
	Volume string `json:"volume"`
	ID     string `json:"id"`
	Chave  string `json:"chave"`
}

type BitLockerChaves struct {
	Volumes []ChaveBitLocker `json:"volumes"`
	Erro    string           `json:"erro,omitempty"`
}

var (
	reChaveBL = regexp.MustCompile(`^\d{6}(-\d{6}){7}$`)
	reIDBL    = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)
)

// lerChavesBitLocker interpreta o JSON do PowerShell (objeto único ou lista) e descarta o que não
// tem o formato de chave de recuperação
func lerChavesBitLocker(saida []byte) ([]ChaveBitLocker, error) {
	s := strings.TrimSpace(string(saida))
	if s == "" {
		return []ChaveBitLocker{}, nil
	}
	var lista []ChaveBitLocker
	if strings.HasPrefix(s, "{") {
		var um ChaveBitLocker
		if err := json.Unmarshal([]byte(s), &um); err != nil {
			return nil, err
		}
		lista = []ChaveBitLocker{um}
	} else if err := json.Unmarshal([]byte(s), &lista); err != nil {
		return nil, err
	}
	r := []ChaveBitLocker{}
	for _, c := range lista {
		c.Volume = strings.TrimSpace(c.Volume)
		if reChaveBL.MatchString(c.Chave) && reIDBL.MatchString(c.ID) && len(c.Volume) <= 260 {
			r = append(r, c)
		}
	}
	return r, nil
}
