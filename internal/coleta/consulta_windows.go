//go:build windows

package coleta

import (
	"context"
	"fmt"
)

func ExecutarConsulta(context.Context, Consulta) (map[string]any, error) {
	return nil, fmt.Errorf("consulta só existe no conector de firewall")
}

func GravarLocal(context.Context, string, string, string, any) (string, error) {
	return "", fmt.Errorf("só existe no conector de firewall")
}
