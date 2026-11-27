// Pacote instalador: atualiza programas do catálogo NSControl a partir do manifesto OFICIAL do
// winget (repositório da Microsoft): link do fabricante + SHA-256 + tipo do instalador. O Central só
// diz "item X, versão Y"; quem escolhe o arquivo e confere a integridade é o agente.
package instalador

import "regexp"

// Item espelha server/catalogo.ts (id → winget + nome em "Programas e Recursos").
type Item struct {
	Winget string
	Padrao *regexp.Regexp
}

var Catalogo = map[string]Item{
	"chrome":      {"Google.Chrome", regexp.MustCompile(`(?i)^Google Chrome$`)},
	"firefox":     {"Mozilla.Firefox", regexp.MustCompile(`(?i)^Mozilla Firefox\b`)},
	"edge":        {"Microsoft.Edge", regexp.MustCompile(`(?i)^Microsoft Edge$`)},
	"acrobat":     {"Adobe.Acrobat.Reader.64-bit", regexp.MustCompile(`(?i)^Adobe Acrobat( Reader)?( DC)?( \(64-bit\))?$`)},
	"foxit":       {"Foxit.FoxitReader", regexp.MustCompile(`(?i)^Foxit (PDF )?Reader\b`)},
	"7zip":        {"7zip.7zip", regexp.MustCompile(`(?i)^7-Zip\b`)},
	"winrar":      {"RARLab.WinRAR", regexp.MustCompile(`(?i)^WinRAR\b`)},
	"java8":       {"Oracle.JavaRuntimeEnvironment", regexp.MustCompile(`(?i)^Java( 8)? Update \d+`)},
	"vlc":         {"VideoLAN.VLC", regexp.MustCompile(`(?i)^VLC media player\b`)},
	"zoom":        {"Zoom.Zoom", regexp.MustCompile(`(?i)^Zoom( Workplace)?(\s*\(.*\))?$`)},
	"anydesk":     {"AnyDesk.AnyDesk", regexp.MustCompile(`(?i)^AnyDesk\b`)},
	"teamviewer":  {"TeamViewer.TeamViewer", regexp.MustCompile(`(?i)^TeamViewer\b`)},
	"notepadpp":   {"Notepad++.Notepad++", regexp.MustCompile(`(?i)^Notepad\+\+`)},
	"putty":       {"PuTTY.PuTTY", regexp.MustCompile(`(?i)^PuTTY\b`)},
	"winscp":      {"WinSCP.WinSCP", regexp.MustCompile(`(?i)^WinSCP\b`)},
	"libreoffice": {"TheDocumentFoundation.LibreOffice", regexp.MustCompile(`(?i)^LibreOffice \d`)},
	"thunderbird": {"Mozilla.Thunderbird", regexp.MustCompile(`(?i)^Mozilla Thunderbird\b`)},
	"keepass":     {"DominikReichl.KeePass", regexp.MustCompile(`(?i)^KeePass Password Safe`)},
	"git":         {"Git.Git", regexp.MustCompile(`(?i)^Git$`)},
	"openvpn":     {"OpenVPNTechnologies.OpenVPN", regexp.MustCompile(`(?i)^OpenVPN \d`)},
	"wireshark":   {"WiresharkFoundation.Wireshark", regexp.MustCompile(`(?i)^Wireshark\b`)},
	"gdrive":      {"Google.GoogleDrive", regexp.MustCompile(`(?i)^Google Drive$`)},
}
