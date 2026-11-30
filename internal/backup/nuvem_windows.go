//go:build windows

package backup

import (
	"io/fs"
	"path/filepath"
	"syscall"
)

// atributos de arquivo "sob demanda" (OneDrive, Google Drive, provedores do Cloud Files): o conteúdo
// está só na nuvem e ler o arquivo o baixa
const (
	atribOffline       = 0x00001000 // FILE_ATTRIBUTE_OFFLINE
	atribRecallAoAbrir = 0x00040000 // FILE_ATTRIBUTE_RECALL_ON_OPEN
	atribRecallAoLer   = 0x00400000 // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
	atribSoNaNuvem     = atribOffline | atribRecallAoAbrir | atribRecallAoLer
	maxSoNaNuvem       = 500_000
)

// SoNaNuvem percorre as pastas (só metadados: não baixa nada) e devolve os arquivos cujo conteúdo
// está só na nuvem
func SoNaNuvem(raizes []string) []string {
	var r []string
	for _, raiz := range raizes {
		_ = filepath.WalkDir(raiz, func(p string, d fs.DirEntry, err error) error {
			if err != nil || len(r) >= maxSoNaNuvem {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			// pastas: só lista (no máximo o Windows busca a lista de nomes na nuvem); quem é pulado é o arquivo
			if d.IsDir() {
				return nil
			}
			i, err := d.Info()
			if err != nil {
				return nil
			}
			if a, ok := i.Sys().(*syscall.Win32FileAttributeData); ok && a.FileAttributes&atribSoNaNuvem != 0 {
				r = append(r, p)
			}
			return nil
		})
	}
	return r
}
