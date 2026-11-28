# Política de privacidade do nsc-agente

*English summary below.*

O nsc-agente é instalado pela empresa (o administrador de TI) nas estações e servidores que ela
administra, com um código de ativação gerado no console do NSControl Central. Ele não é destinado a
uso pessoal e não roda sem esse código.

## O que é enviado

Somente ao Central da empresa (`agentes.nscontrol.com.br`), por TLS mútuo:

- **Identificação da máquina:** nome, domínio, sistema operacional, hardware, discos, interfaces de rede
  (IP e MAC) e o nome do usuário com sessão aberta.
- **Programas instalados:** nome, versão, fabricante e data de instalação.
- **Postura de segurança:** estado do antivírus, das atualizações, do BitLocker, do firewall do Windows,
  administradores locais e configurações de risco.
- **Eventos de segurança:** detecções do antivírus, uso de dispositivos USB de armazenamento e, se o
  EDR estiver ligado pela empresa, os alertas das regras de detecção (com o processo, o caminho, a linha
  de comando e o usuário envolvidos). Os demais eventos ficam na máquina.
- **Saúde:** espaço em disco, SMART e bateria.
- **Conector de firewall** (só quando instalado num firewall NSControl da empresa): estado do firewall,
  dos links e dos túneis, aparelhos da rede local (IP, MAC e nome), resumos por hora da navegação que
  passa pelo proxy da empresa (sites, usuários, volume e bloqueios) e o resultado das buscas feitas no
  console (por IP, MAC, domínio ou usuário). Com o módulo Threat Intelligence, também a lista dos
  domínios acessados na última hora, que o Central confere com listas públicas de endereços maliciosos
  e descarta em seguida (a lista não fica guardada).

Nas estações, o agente **não** coleta conteúdo de arquivos, e-mails, mensagens, senhas, histórico do
navegador nem capturas de tela.

## Quem vê

A empresa que instalou o agente (usuários do console que ela autorizou) e a equipe de suporte da
NSControl que presta o serviço. Os dados não são vendidos nem compartilhados com terceiros.

## Como parar o envio

- O administrador da empresa remove a estação no console: o agente para de enviar na hora.
- Na máquina, com permissão de administrador: `nsc-agente desinstalar` (remove o serviço e os dados
  locais), ou pelo painel de serviços do sistema operacional.

## Contato

suporte@nscontrol.com.br

---

**English summary:** the agent is deployed by an organization's IT administrator with an activation
code and sends, only to that organization's NSControl Central over mutual TLS: device identification,
installed software, security posture, security events (antivirus detections, USB storage use and,
when enabled, EDR rule alerts) and hardware health. When installed on an NSControl firewall it also
sends firewall status and hourly summaries of web traffic through the company proxy, plus the list of
domains accessed in the last hour, which the Central checks against public threat feeds and discards. On workstations
it does not collect file contents, e-mail, messages, passwords, browser history or screenshots. Sending stops when the device is removed in the
console or when `nsc-agente desinstalar` is run on the machine.
