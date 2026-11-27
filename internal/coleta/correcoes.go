package coleta

// Correções em 1 clique: lista FECHADA (o Central só escolhe o item e se é para desfazer). Cada
// correção guarda o estado anterior para o "desfazer" voltar exatamente ao que era.

var Correcoes = map[string]string{
	"llmnr_netbios": "Desligar LLMNR e NetBIOS",
	"firewall":      "Ligar o firewall do Windows nos três perfis",
	"smb1":          "Desligar o SMBv1",
	"convidado":     "Desativar a conta Convidado",
	"rdp_nla":       "Exigir NLA na Área de Trabalho Remota",
	"uac":           "Ligar o Controle de Conta de Usuário (UAC)",
}
