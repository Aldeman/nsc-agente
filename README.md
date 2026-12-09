# nsc-agente

`nsc-agente` é o agente de estações do **NSControl Central** (Windows e Linux), escrito em Go.
Licença: [GNU AGPL-3.0](LICENSE).
Assinatura de código: o `.exe` das releases é assinado (Authenticode) com certificado Certum Open Source
Code Signing — ver [Code signing policy](#code-signing-policy).

> *English summary:* endpoint agent for the NSControl Central management console. It collects
> inventory, security posture (Windows Defender, Windows Update, BitLocker, firewall…), installed
> software and security events, and runs a **closed list** of actions requested by the console
> (e.g. Defender scan, approved software update, network isolation). There is no "run arbitrary
> command/script" capability. All communication uses mutual TLS; every command, update and content
> package is signed (Ed25519) and verified by the agent. Licensed under AGPL-3.0.

## O que o agente faz

- **Coleta (só leitura):** inventário (hardware, sistema, discos, rede), programas instalados,
  postura de segurança (Defender, Windows Update, BitLocker, firewall do Windows, administradores
  locais, SMB1, LLMNR, Controle Inteligente de Aplicativos), saúde (discos, bateria) e eventos de
  segurança (Defender, USB e, com o EDR ligado, alertas das regras recebidas do Central).
- **Ações (lista fechada, compilada no agente):** atualizar assinaturas / verificar com o Defender,
  atualizar um programa do catálogo, instalar atualizações do Windows, aplicar correções de postura
  conhecidas, política de USB, encerrar um processo, isolar/liberar a estação na rede, ligar/desligar
  o EDR. Não existe execução de comando ou script arbitrário.
- **Conector de firewall:** quando instalado num firewall NSControl, faz leituras locais
  (somente GET em 127.0.0.1) e envia o resultado ao Central. Nunca altera o firewall.

## Segurança

- **Canal:** TLS mútuo com a CA do Central (`internal/cliente/central-ca.pem`). A estação só entra com
  um código de ativação e é removida no console a qualquer momento.
- **Comandos:** assinados (Ed25519) pelo Central, para uma estação específica, com prazo e execução
  única (`internal/comandos`).
- **Atualização automática:** manifesto assinado com uma chave separada; o agente confere o SHA-256 do
  binário e volta sozinho para a versão anterior se a nova não subir (`internal/atualizacao`).
- **Conteúdo:** regras do EDR, configuração do Sysmon e o plano de leitura do conector de firewall vêm
  do Central num pacote assinado (`internal/conteudo`); o agente só aceita endereços locais e caminhos
  validados.

As chaves privadas nunca fazem parte deste repositório.

## Compilar

```sh
go test ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.versao=$(cat VERSAO)" -o nsc-agente-windows-amd64.exe ./cmd/nsc-agente
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.versao=$(cat VERSAO)" -o nsc-agente-linux-amd64 ./cmd/nsc-agente
```

Os binários oficiais são compilados pelo GitHub Actions deste repositório (`.github/workflows/build.yml`).

## Instalar e remover

```sh
nsc-agente instalar <CÓDIGO>    # ativa e instala como serviço (administrador/root)
nsc-agente status
nsc-agente desinstalar          # remove o serviço e os dados locais
```

No Windows a pasta de dados é `C:\ProgramData\NSControl\Agente`; no Linux, `/var/lib/nscontrol-agente`.

## Privacidade

Veja [PRIVACIDADE.md](PRIVACIDADE.md): o que é enviado, para onde, e como parar o envio.

## Code signing policy

Windows release binaries are Authenticode-signed with a **Certum Open Source Code Signing** certificate
issued to *Open Source Developer ALDEMAN ROCHA QUIROGA* (SHA-1 thumbprint
`44DE55C510EBAAC7D4FA2633D9A4151A2DD5C1FA`), with an RFC 3161 timestamp from Certum.

The binaries are built from the tagged source (`go build -trimpath`, see `.github/workflows/build.yml`
for the same build in CI), signed by the maintainer, and published in
[Releases](https://github.com/Aldeman/nsc-agente/releases) together with `SHA256SUMS`. The very same
signed files are the ones delivered by the automatic update of NSControl Central. Releases up to
v0.22.0 are not Authenticode-signed.

To check a downloaded file on Windows: right-click → Properties → *Digital Signatures*, or
`Get-AuthenticodeSignature nsc-agente-windows-amd64.exe`.

**Team roles**
- Committers and reviewers: [Aldeman](https://github.com/Aldeman) (NSControl)
- Approvers: [Aldeman](https://github.com/Aldeman) (NSControl)

**Privacy policy:** this program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it. The agent only sends data
to the management console configured by the organization's administrator at installation time; what is
collected is described in [PRIVACIDADE.md](PRIVACIDADE.md).
