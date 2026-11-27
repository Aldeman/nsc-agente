//go:build windows

package coleta

import (
	"context"
	"fmt"
)

func ExecutarConsulta(context.Context, Consulta) (map[string]any, error) {
	return nil, fmt.Errorf("consulta só existe no conector de firewall")
}
