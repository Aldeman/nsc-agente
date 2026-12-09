package edr

import (
	"archive/zip"
	"bytes"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// Conteúdo das iscas: documentos de verdade (abrem no Excel, no Word e no leitor de PDF) com dados fictícios.
// Se alguém abrir por curiosidade, vê um relatório comum, não um arquivo estranho.

func linhasFicticias(quando time.Time) [][]string {
	nomes := []string{"Comercial Silva", "Distribuidora Norte", "Clinica Bem Estar", "Auto Pecas Sol", "Mercado Central", "Construtora Lima",
		"Papelaria Avenida", "Transportes Rocha", "Farmacia Popular", "Hotel Beira Mar"}
	sit := []string{"Pago", "Em aberto", "Vencido", "Parcial"}
	n := 60 + rand.IntN(140)
	d := quando.AddDate(0, -2, 0)
	r := [][]string{{"Data", "Documento", "Cliente", "Valor", "Situacao"}}
	for i := 0; i < n; i++ {
		d = d.Add(time.Duration(rand.IntN(20)) * time.Hour)
		r = append(r, []string{d.Format("02/01/2006"), fmt.Sprintf("NF-%06d", 10000+rand.IntN(90000)), nomes[rand.IntN(len(nomes))],
			fmt.Sprintf("%d.%02d", 100+rand.IntN(20000), rand.IntN(100)), sit[rand.IntN(len(sit))]})
	}
	return r
}

// gerarDocumento: conteúdo conforme a extensão; extensão desconhecida vira texto separado por ";"
func gerarDocumento(ext string, quando time.Time) ([]byte, error) {
	l := linhasFicticias(quando)
	switch strings.ToLower(ext) {
	case ".xlsx":
		return xlsx(l, quando)
	case ".docx":
		return docx(l, quando)
	case ".pdf":
		return pdf(l), nil
	}
	var sb strings.Builder
	for _, x := range l {
		sb.WriteString(strings.Join(x, ";") + "\r\n")
	}
	return []byte(sb.String()), nil
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

const xmlCab = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"
const relsNS = `http://schemas.openxmlformats.org/package/2006/relationships`
const relDoc = `http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument`

func compactar(arquivos [][2]string, quando time.Time) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, a := range arquivos {
		w, err := z.CreateHeader(&zip.FileHeader{Name: a[0], Method: zip.Deflate, Modified: quando})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(a[1])); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func xlsx(l [][]string, quando time.Time) ([]byte, error) {
	var sb strings.Builder
	for i, linha := range l {
		fmt.Fprintf(&sb, `<row r="%d">`, i+1)
		for j, v := range linha {
			ref := fmt.Sprintf("%c%d", 'A'+j, i+1)
			if i > 0 && j == 3 {
				fmt.Fprintf(&sb, `<c r="%s"><v>%s</v></c>`, ref, v)
			} else {
				fmt.Fprintf(&sb, `<c r="%s" t="inlineStr"><is><t>%s</t></is></c>`, ref, xmlEsc(v))
			}
		}
		sb.WriteString(`</row>`)
	}
	return compactar([][2]string{
		{"[Content_Types].xml", xmlCab + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`},
		{"_rels/.rels", xmlCab + `<Relationships xmlns="` + relsNS + `"><Relationship Id="rId1" Type="` + relDoc + `" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", xmlCab + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="Planilha1" sheetId="1" r:id="rId1"/></sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", xmlCab + `<Relationships xmlns="` + relsNS + `"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`},
		{"xl/worksheets/sheet1.xml", xmlCab + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>` + sb.String() + `</sheetData></worksheet>`},
	}, quando)
}

func docx(l [][]string, quando time.Time) ([]byte, error) {
	var sb strings.Builder
	par := func(s string) { sb.WriteString(`<w:p><w:r><w:t xml:space="preserve">` + xmlEsc(s) + `</w:t></w:r></w:p>`) }
	par("Relatorio de lancamentos - " + quando.Format("01/2006"))
	par("")
	for _, x := range l {
		par(strings.Join(x, "   "))
	}
	return compactar([][2]string{
		{"[Content_Types].xml", xmlCab + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"_rels/.rels", xmlCab + `<Relationships xmlns="` + relsNS + `"><Relationship Id="rId1" Type="` + relDoc + `" Target="word/document.xml"/></Relationships>`},
		{"word/document.xml", xmlCab + `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + sb.String() + `</w:body></w:document>`},
	}, quando)
}

// pdf: uma página A4 em Helvetica (texto só ASCII), com a tabela de referência cruzada correta
func pdf(l [][]string) []byte {
	var txt strings.Builder
	txt.WriteString("BT /F1 9 Tf 40 800 Td 12 TL\n")
	esc := strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`)
	for i, x := range l {
		if i >= 62 { // o que cabe na página
			break
		}
		fmt.Fprintf(&txt, "(%s) Tj T*\n", esc.Replace(strings.Join(x, "    ")))
	}
	txt.WriteString("ET")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", txt.Len(), txt.String()),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	pos := make([]int, len(objs))
	for i, o := range objs {
		pos[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, p := range pos {
		fmt.Fprintf(&b, "%010d 00000 n \n", p)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}
