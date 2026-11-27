package instalador

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const tamanhoMax = 1 << 30 // 1 GB

var reVersao = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]{0,48}$`)

// cliente para internet (repositório do winget e site do fabricante): raízes do sistema, sem a CA
// do Central, sem proxy (o firewall libera a saída do agente)
var web = &http.Client{Timeout: 30 * time.Minute}

func urlManifesto(winget, versao string) string {
	caminho := strings.ToLower(winget[:1]) + "/" + strings.ReplaceAll(winget, ".", "/")
	return fmt.Sprintf("https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/%s/%s/%s.installer.yaml", caminho, versao, winget)
}

func baixar(ctx context.Context, url string, w io.Writer, limite int64) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "NSControl-Agente")
	r, err := web.Do(req)
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s: HTTP %d", url, r.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(r.Body, limite+1))
	if err == nil && n > limite {
		err = fmt.Errorf("arquivo grande demais")
	}
	return n, err
}

// Atualizar baixa o instalador oficial da versão pedida, confere hash e assinatura e instala em
// silêncio. pasta = diretório protegido do agente (só SYSTEM/Administradores).
func Atualizar(ctx context.Context, item, versao, pasta string) (string, error) {
	it, ok := Catalogo[item]
	if !ok {
		return "", fmt.Errorf("item fora do catálogo: %q", item)
	}
	if !reVersao.MatchString(versao) {
		return "", fmt.Errorf("versão inválida: %q", versao)
	}
	var man strings.Builder
	if _, err := baixar(ctx, urlManifesto(it.Winget, versao), &man, 2<<20); err != nil {
		return "", fmt.Errorf("manifesto oficial não encontrado para %s %s: %w", it.Winget, versao, err)
	}
	esc, err := Escolher([]byte(man.String()), it.Winget)
	if err != nil {
		return "", err
	}
	if esc.Versao != versao {
		return "", fmt.Errorf("manifesto de outra versão (%s)", esc.Versao)
	}

	tmp := filepath.Join(pasta, "instaladores")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return "", err
	}
	ext := ".exe"
	if esc.Tipo == "msi" || esc.Tipo == "wix" {
		ext = ".msi"
	}
	arquivo := filepath.Join(tmp, fmt.Sprintf("%s-%s%s", item, versao, ext))
	defer os.Remove(arquivo)
	f, err := os.OpenFile(arquivo, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := baixar(ctx, esc.URL, io.MultiWriter(f, h), tamanhoMax)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("download: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != esc.SHA256 {
		return "", fmt.Errorf("SHA-256 do instalador não confere com o manifesto oficial (o fabricante pode ter trocado o arquivo; tente mais tarde)")
	}
	assinatura, err := verificarAssinatura(arquivo)
	if err != nil {
		return "", err
	}

	codigo, saida, err := executar(ctx, esc, arquivo)
	if err != nil {
		return "", err
	}
	if !esc.Sucesso[codigo] {
		return "", fmt.Errorf("instalador terminou com código %d %s", codigo, saida)
	}
	r := fmt.Sprintf("%s %s instalado (%s, %.1f MB, hash conferido, %s)", item, versao, esc.Tipo, float64(n)/1e6, assinatura)
	if codigo == 3010 || codigo == 1641 {
		r += "; reinício necessário para concluir"
	}
	return r, nil
}
