//go:build windows

package coleta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/yusufpapurcu/wmi"

	"golang.org/x/sys/windows/registry"
)

// Política nativa do Windows "Acesso a armazenamento removível" (a mesma do GPO), escrita direto no
// registro. Vale para dispositivos conectados depois; um pendrive já conectado precisa ser reconectado.
// Não afeta teclado, mouse, impressora nem leitor de token: só armazenamento.

const chaveRemovivel = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`

// classes de armazenamento: discos removíveis, CD/DVD, disquete e celulares/câmeras (WPD)
var classesUSB = []string{
	"{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}",
	"{53f56308-b6bf-11d0-94f2-00a0c91efb8b}",
	"{53f56311-b6bf-11d0-94f2-00a0c91efb8b}",
	"{6AC27878-A6FA-4155-BA85-F98F491D4F33}",
	"{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}",
}

func regUm(caminho, nome string) bool {
	v, ok := regNumero(registry.LOCAL_MACHINE, caminho, nome)
	return ok && v == 1
}

// 2ª trava, que vale em qualquer edição e sem reiniciar (a política acima não segurou o pendrive no
// Windows 11 Home em 26/11): driver de armazenamento USB desligado (bloqueado) e proteção de gravação
// do Windows (só leitura). Os valores originais ficam em usb-original.json para voltar exatamente.
const (
	chaveServicos  = `SYSTEM\CurrentControlSet\Services\`
	chaveProtecao  = `SYSTEM\CurrentControlSet\Control\StorageDevicePolicies`
	startDesligado = 4
)

var driversUSB = []string{"USBSTOR", "UASPStor"}

func driverDesligado(nome string) bool {
	v, ok := regNumero(registry.LOCAL_MACHINE, chaveServicos+nome, "Start")
	return ok && v == startDesligado
}

// ModoUSB lê o modo que REALMENTE vale: só a política RemovableStorageDevices não basta (no Windows
// Home ela não segurou), então bloqueado = driver desligado e só leitura = proteção de gravação ligada.
// Política aplicada pela metade conta como "liberado" e o Central reaplica o modo completo.
func ModoUSB() string {
	if driverDesligado("USBSTOR") {
		return "bloqueado"
	}
	if regUm(chaveProtecao, "WriteProtect") {
		return "leitura"
	}
	return "liberado"
}

type usbOriginal struct {
	Start        map[string]uint64 `json:"start"`
	WriteProtect *uint64           `json:"writeProtect"`
}

func arqUsbOriginal(pasta string) string { return filepath.Join(pasta, "usb-original.json") }

func setDword(caminho, nome string, v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, caminho, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(nome, v)
}

// travas aplica/retira a 2ª trava. Guarda o original só na 1ª vez que mexe.
func travas(pasta, modo string) error {
	var orig usbOriginal
	b, err := os.ReadFile(arqUsbOriginal(pasta))
	temOriginal := err == nil && json.Unmarshal(b, &orig) == nil
	if !temOriginal && modo != "liberado" {
		orig = usbOriginal{Start: map[string]uint64{}}
		for _, d := range driversUSB {
			if v, ok := regNumero(registry.LOCAL_MACHINE, chaveServicos+d, "Start"); ok {
				orig.Start[d] = v
			}
		}
		if v, ok := regNumero(registry.LOCAL_MACHINE, chaveProtecao, "WriteProtect"); ok {
			orig.WriteProtect = &v
		}
		b, _ := json.Marshal(orig)
		if err := os.WriteFile(arqUsbOriginal(pasta), b, 0o600); err != nil {
			return err
		}
		temOriginal = true
	}
	if !temOriginal {
		return nil // liberado e nunca mexemos: nada a desfazer
	}
	for d, v := range orig.Start {
		alvo := uint32(v)
		if modo == "bloqueado" {
			alvo = startDesligado
		}
		if err := setDword(chaveServicos+d, "Start", alvo); err != nil {
			return fmt.Errorf("driver %s: %w", d, err)
		}
	}
	switch {
	case modo == "leitura":
		err = setDword(chaveProtecao, "WriteProtect", 1)
	case orig.WriteProtect != nil:
		err = setDword(chaveProtecao, "WriteProtect", uint32(*orig.WriteProtect))
	default:
		err = gravar(chaveProtecao, "WriteProtect", false)
	}
	if err != nil {
		return fmt.Errorf("proteção de gravação: %w", err)
	}
	if modo == "liberado" {
		_ = os.Remove(arqUsbOriginal(pasta))
	}
	return nil
}

// reiniciarConectados: pendrive já espetado passa a obedecer na hora (sem tirar e pôr)
func reiniciarConectados() int {
	var devs []struct{ PNPDeviceID string }
	if wmi.Query("SELECT PNPDeviceID FROM Win32_PnPEntity WHERE Service = 'USBSTOR' OR Service = 'UASPStor'", &devs) != nil {
		return 0
	}
	n := 0
	pnputil := filepath.Join(os.Getenv("SystemRoot"), "System32", "pnputil.exe")
	for _, d := range devs {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if exec.CommandContext(ctx, pnputil, "/restart-device", d.PNPDeviceID).Run() == nil {
			n++
		}
		cancel()
	}
	return n
}

func gravar(caminho, nome string, ligado bool) error {
	if !ligado {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, caminho, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer k.Close()
		if err := k.DeleteValue(nome); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, caminho, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(nome, 1)
}

// AplicarUSB grava a política (e a 2ª trava) e confere lendo de volta
func AplicarUSB(pasta, modo string) (bool, string) {
	if modo != "liberado" && modo != "leitura" && modo != "bloqueado" {
		return false, "modo inválido"
	}
	err := gravar(chaveRemovivel, "Deny_All", modo == "bloqueado")
	for _, c := range classesUSB {
		if err != nil {
			break
		}
		if err = gravar(chaveRemovivel+`\`+c, "Deny_Read", false); err == nil {
			err = gravar(chaveRemovivel+`\`+c, "Deny_Write", modo == "leitura")
		}
	}
	if err == nil {
		err = travas(pasta, modo)
	}
	if err != nil {
		return false, fmt.Sprintf("falha ao gravar a política: %v", err)
	}
	reiniciados := reiniciarConectados()
	if atual := ModoUSB(); atual != modo {
		return false, fmt.Sprintf("a política não ficou como pedido (em vigor: %s) — um GPO do domínio pode estar definindo outra", atual)
	}
	textos := map[string]string{
		"liberado":  "armazenamento USB liberado",
		"leitura":   "armazenamento USB em só leitura",
		"bloqueado": "armazenamento USB bloqueado",
	}
	if reiniciados > 0 {
		return true, fmt.Sprintf("%s (%d dispositivo(s) conectado(s) reiniciado(s) para valer na hora)", textos[modo], reiniciados)
	}
	return true, textos[modo]
}
