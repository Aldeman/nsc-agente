package edr

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
)

// complementoIPv4: faixas "a-b" com todo o IPv4 MENOS os IPs permitidos — vira o remoteip das regras
// de BLOQUEIO do firewall do Windows (regra de bloqueio vence qualquer regra de permissão existente)
func complementoIPv4(permitidos []string) (string, error) {
	var nums []uint32
	vistos := map[uint32]bool{}
	for _, s := range permitidos {
		ip := net.ParseIP(strings.TrimSpace(s)).To4()
		if ip == nil {
			return "", fmt.Errorf("IP inválido: %q", s)
		}
		n := binary.BigEndian.Uint32(ip)
		if !vistos[n] {
			vistos[n] = true
			nums = append(nums, n)
		}
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	ipDe := func(n uint32) string {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, n)
		return net.IP(b).String()
	}
	var faixas []string
	inicio := uint64(0)
	for _, n := range nums {
		if uint64(n) > inicio {
			faixas = append(faixas, ipDe(uint32(inicio))+"-"+ipDe(n-1))
		}
		inicio = uint64(n) + 1
	}
	if inicio <= 0xFFFFFFFF {
		faixas = append(faixas, ipDe(uint32(inicio))+"-255.255.255.255")
	}
	return strings.Join(faixas, ","), nil
}

// processos que nunca são encerrados por comando (derrubariam o Windows ou o próprio agente)
var protegidos = map[string]bool{
	"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "lsaiso.exe": true, "svchost.exe": true, "fontdrvhost.exe": true, "dwm.exe": true, "msmpeng.exe": true,
	"registry": true, "memcompression": true, "secure system": true,
}

func Protegido(imagem string) bool {
	i := strings.LastIndexAny(imagem, `\/`)
	nome := strings.ToLower(imagem[i+1:])
	return protegidos[nome] || strings.HasPrefix(nome, "nsc-agente")
}
