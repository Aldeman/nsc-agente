# nsc-agente

`nsc-agente` é o agente de estações do **NSControl Central** (Windows e Linux), escrito em Go.
Licença: [GNU AGPL-3.0](LICENSE).
Assinatura de código: free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org) — ver [Code signing policy](#code-signing-policy).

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

Free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

> Status: application to the SignPath Foundation in progress. Until it is approved, the binaries in
> [Releases](https://github.com/Aldeman/nsc-agente/releases) are built by GitHub Actions from the tagged
> source (see `.github/workflows/build.yml` and `SHA256SUMS`) but are **not yet Authenticode-signed**.

Only binaries built by the GitHub Actions workflow of this repository, from a tagged commit, are signed.

**Team roles**
- Committers and reviewers: [Aldeman](https://github.com/Aldeman) (NSControl)
- Approvers: [Aldeman](https://github.com/Aldeman) (NSControl)

**Privacy policy:** this program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it. The agent only sends data
to the management console configured by the organization's administrator at installation time; what is
collected is described in [PRIVACIDADE.md](PRIVACIDADE.md).
