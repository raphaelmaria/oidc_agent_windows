# OIDC Credential Provider para Windows (Keycloak)

[![Version](https://img.shields.io/badge/version-0.2.0-red)]
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)
![Plataforma](https://img.shields.io/badge/plataforma-Windows%2010%2F11%20x64-blue.svg)

Login no Windows com a conta corporativa do **Keycloak**, direto na tela de logon. O usuário entra com a mesma senha do SSO (ou pelo QR Code no celular), a conta local é criada automaticamente no primeiro acesso, e a permissão de administrador é temporária e controlada por grupo no Keycloak.

> *English summary: Windows Credential Provider that signs users in with Keycloak (OIDC). Just-in-time local accounts, SSO password or QR code (device flow) sign-in, offline logon, and 24-hour admin elevation driven by a Keycloak group.*

---

## A dor que ele resolve

Muitas empresas fazem o login das máquinas Windows por ferramentas pagas de gestão de identidade, como o **JumpCloud**. Sem uma ferramenta assim, cada máquina teria contas locais criadas e mantidas à mão, com estes problemas:

- **Senhas separadas:** a senha do Windows não tem relação com a conta corporativa. Quem sai da empresa continua conseguindo entrar na máquina até alguém lembrar de desativar a conta.
- **Administrador permanente:** quem precisa instalar algo uma vez acaba virando admin para sempre, porque não há quem tire a permissão depois.
- **Trabalho manual de TI:** criar conta, resetar senha e conceder admin, máquina por máquina.

O Keycloak não tem um componente nativo para a tela de logon do Windows. As soluções de mercado que fazem isso são pagas (JumpCloud, Okta Device Access) ou dependem da Microsoft (Entra ID federado). Este projeto preenche essa lacuna com uma solução própria e de código aberto.

## Para que serve

| Necessidade | Como o projeto atende |
| --- | --- |
| Uma senha só | O usuário entra no Windows com a **senha do SSO**. A senha local passa a ser a mesma. |
| Login sem senha | Com a senha em branco, o login é pelo **QR Code**: o usuário confirma no celular. |
| Contas criadas sozinhas | No primeiro acesso, a conta local é **criada automaticamente** para quem tem conta ativa no Keycloak. |
| Admin temporário | Quem está no grupo `windows-admin-24h` do Keycloak vira administrador por **24 horas**. Depois disso, a permissão é removida automaticamente, mesmo sem rede. |
| Desligamento | Usuário desabilitado no Keycloak tem a **conta local desativada** pelo agente. |
| Trabalho fora da rede | **Login offline** com a senha do SSO do último login online. |

## Onde usar

- Notebooks e desktops **Windows 10 (1903+) ou Windows 11, x64**, fora de domínio Active Directory.
- Organizações que usam o **Keycloak** como provedor de identidade. Qualquer realm do Keycloak funciona: basta informar o endereço dele na instalação.
- Distribuição em massa por MSI (Fleet, Intune, GPO ou qualquer ferramenta que execute `msiexec`).

**Não é para:**

- máquinas em domínio AD, onde o login já vem do controlador de domínio;
- acesso pela Área de Trabalho Remota com NLA ligado. Nesse caso a tela de logon da máquina é pulada, então use o console.

---

## Como funciona

### Componentes

| Componente | O que faz |
| --- | --- |
| **Credential Provider** (`OIDCCredentialProvider.dll`) | O "tile" da tela de logon. Roda dentro do LogonUI como SYSTEM. Fala com o Keycloak, cria a conta local, ajusta a senha e concede o admin temporário. |
| **OIDC Agent** (serviço `OIDCAgent`) | Roda em segundo plano como LocalSystem. Remove o admin quando as 24h vencem, remove de quem saiu do grupo e desativa a conta de quem foi desabilitado no Keycloak. |
| **Instalador** (`OIDCCredentialProvider.msi`) | Instala os dois, registra o tile e grava a configuração e os segredos em locais protegidos. |

### Login com a senha do SSO

```mermaid
sequenceDiagram
    actor U as Usuário
    participant T as Tile (tela de logon)
    participant K as Keycloak
    participant W as Windows

    U->>T: usuário + senha do SSO (+ código OTP)
    T->>K: valida usuário e senha
    alt Keycloak aceita
        K-->>T: token com os grupos do usuário
        T->>W: cria a conta local (1º acesso) e iguala a senha à do SSO
        T->>W: grupo windows-admin-24h? concede admin por 24h
        T->>W: entra na sessão
    else Keycloak fora do ar (offline)
        T->>W: o Windows confere a senha local (a do último login online)
    else senha ou OTP inválidos
        T-->>U: mostra o motivo, não entra
    end
```

### Login pelo QR Code

1. O usuário digita o login e deixa a senha **em branco**.
2. O tile mostra um **QR Code** e um código.
3. O usuário aponta a câmera do celular, entra no SSO e confirma.
4. O tile recebe a confirmação do Keycloak e entra no Windows. A conta usa uma senha local aleatória, que fica guardada protegida no sistema e que o usuário não precisa saber.

### Administrador por 24 horas

1. A TI coloca o usuário no grupo **`windows-admin-24h`** no Keycloak.
2. No próximo login, o tile adiciona a conta ao grupo **Administradores** e registra a expiração (agora + 24h). Logar de novo não estende uma concessão ainda válida.
3. O **OIDC Agent** verifica a cada 15 minutos e logo depois de cada logon. Ele retira o admin quando:
   - as 24h acabam, mesmo sem rede;
   - o usuário sai do grupo no Keycloak;
   - o usuário é desabilitado no Keycloak.

O agente só mexe em contas criadas por este projeto. A conta de emergência (gerenciada pelo **Windows LAPS**) e as demais contas locais ficam intactas.

Detalhes do agente e do contrato entre ele e a DLL: [docs/AGENTE_OIDC.md](docs/AGENTE_OIDC.md).

---

## Como usar

### 1. Preparar o Keycloak

No realm do Keycloak que será usado:

1. **Client `windows-login`** (usado pelo tile):
   - *Client authentication*: **ON** (confidencial)
   - *Direct access grants*: **ON** (login com senha)
   - *OAuth 2.0 Device Authorization Grant*: **ON** (QR Code)
   - Mapper **Group Membership** chamado `groups`, incluído no access token.
2. **Client `windows-agent`** (usado pelo agente):
   - *Client authentication*: **ON**, *Service accounts roles*: **ON**, demais fluxos **OFF**
   - Em *Service account roles*, atribuir `realm-management` → **`view-users`**.
3. **Grupo `windows-admin-24h`** na raiz do realm.

### 2. Instalar na máquina

Em um PowerShell **como Administrador**:

```powershell
msiexec /i OIDCCredentialProvider.msi /l*v install.log `
  AUTHORITY="https://<seu-keycloak>/realms/<seu-realm>" `
  CLIENTID="windows-login"  CLIENTSECRET="<secret do windows-login>" `
  AGENTCLIENTID="windows-agent" AGENTCLIENTSECRET="<secret do windows-agent>"
```

- Os *client secrets* vão para `HKLM\SOFTWARE\OIDCCredentialProvider\Secrets`, que só SYSTEM e Administradores podem ler. Nunca coloque os secrets no repositório nem no `settings.json`.
- Instalado sobre uma versão anterior, o MSI atualiza no lugar.
- Depois de instalar, **saia da sessão** para a tela de logon carregar o tile.

> Teste primeiro em uma **VM com snapshot**. O tile roda dentro da tela de logon, e um erro nele pode impedir o login.

### 3. Entrar no Windows

Na tela de logon, escolha o tile do SSO e preencha:

| Campo | O que digitar |
| --- | --- |
| Usuário ou e-mail | `nome.sobrenome` ou `nome.sobrenome@suaempresa.com` |
| Senha do SSO | A senha do Keycloak. **Em branco** para entrar pelo QR Code. |
| Código OTP | O código de 6 dígitos do app autenticador, se a sua conta usar. |

### 4. Configuração opcional

| Onde | Valor | Efeito |
| --- | --- | --- |
| `HKLM\SOFTWARE\OIDCCredentialProvider\Configuration` | `PasswordLogin` (DWORD) = `0` | Desliga o login com senha. Fica só o QR Code. |
| `HKLM\SOFTWARE\OIDCCredentialProvider\Agent` | `IntervalMinutes` (DWORD) | Intervalo de verificação do agente (padrão 15). |
| `HKLM\SOFTWARE\OIDCCredentialProvider\Agent` | `DisableInactiveAccounts` (DWORD) = `0` | O agente só remove o admin e não desativa contas. |
| `resources/settings.json` | `authentication.*` | Grupo de admin, horas de elevação, criação de contas etc. |

### 5. Desinstalar

```powershell
msiexec /x OIDCCredentialProvider.msi
```

As contas locais criadas continuam existindo. Remova-as manualmente se for o caso.

---

## Diagnóstico

```powershell
# Estado das contas gerenciadas (admin, expiração, último logon)
& "C:\Program Files\OIDC Credential Provider\bin\OIDCAgent.exe" --status

# Eventos do tile e do agente
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='OIDC Credential Provider'} -MaxEvents 30
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='OIDCAgent'} -MaxEvents 30

# Log detalhado do tile (gravado pelo LogonUI)
Get-Content C:\Windows\Temp\oidc_debug.log -Tail 50

# Logons recusados pelo Windows (status e motivo)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5
```

| Sintoma | Causa provável |
| --- | --- |
| "O SSO recusou o login: senha ou código OTP inválidos" | Senha errada, OTP ausente ou expirado, ou bloqueio temporário do Keycloak por tentativas erradas. |
| "O login com senha não está habilitado..." | *Direct access grants* desligado no client `windows-login`. |
| "Aguarde 1 minuto antes de tentar de novo" | Proteção do tile contra tentativas seguidas. |
| Tile não aparece | Acesso por RDP com NLA, ou DLL não registrada (verifique `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{B5FD6F1D-129E-4BFF-9340-03606312F52B}`). |
| Offline: "a senha não confere" | A senha do SSO foi trocada depois do último login online nesta máquina. Use a senha anterior ou conecte-se à rede. |

---

## Segurança

- **A senha do SSO não é guardada.** Ela só é usada para validar no Keycloak e para definir a senha local, que o Windows armazena como sempre (hash).
- **Login offline:** confere só a senha local, sem OTP. Não reativa a conta nem concede admin.
- **Login com senha:** não passa pelo MFA web do Keycloak, só pelo OTP. Se a política exigir outro fator, desligue com `PasswordLogin = 0` e use o QR Code.
- **Senhas salvas pelo usuário:** quando a senha do SSO é trocada no Keycloak, o próximo login online redefine a senha local. As senhas salvas pelo usuário no Windows (navegador, apps) se perdem.
- **Grupos locais por SID** (`S-1-5-32-544` / `545`), o que funciona em Windows em qualquer idioma.
- **Privilégio do tile:** ele roda como SYSTEM. Qualquer mudança no código exige revisão cuidadosa. Os binários ainda **não são assinados** digitalmente.
- **Admin temporário:** um administrador da máquina, inclusive o temporário, consegue parar o serviço do agente. Monitore o serviço (Fleet/osquery).

Revisão de segurança do código herdado: [docs/REVISAO_WINDOWS11_KEYCLOAK_SEGURANCA.md](docs/REVISAO_WINDOWS11_KEYCLOAK_SEGURANCA.md).

---

## Compilar a partir do código

Pré-requisitos (só Windows):

- **Visual Studio 2022 Build Tools** com o workload *Desktop development with C++* (MSVC v143) e o **Windows 11 SDK**
- **.NET SDK 8+** e **WiX Toolset 6** (`dotnet tool install --global wix --version 6.*`), só para gerar o MSI

```powershell
# DLL, agente, app de teste e instalador (Release)
.\build.ps1 -Configuration Release -BuildInstaller

# Instalar as dependências automaticamente (como Administrador)
.\build.ps1 -Configuration Release -BuildInstaller -AutoInstallDependencies
```

Saídas:

| Arquivo | Caminho |
| --- | --- |
| Instalador | `x64\Release\OIDC Credential Provider - Installer\OIDCCredentialProvider.msi` |
| Tile | `x64\Release\OIDC Credential Provider\OIDCCredentialProvider.dll` |
| Agente | `x64\Release\OIDC Agent\OIDCAgent.exe` |

### Estrutura do repositório

```text
src/, include/         Credential Provider (DLL) e código compartilhado
agent/                 OIDC Agent (serviço Windows)
resources/             settings.json, ícones, bitmap do tile, .rc/.def
scripts/               Register-OIDC.ps1 / Unregister-OIDC.ps1 (usados pelo MSI)
Product.wxs            Definição do instalador (WiX 6)
docs/                  Documentação do agente e revisão de segurança
```

---

## Situação do projeto

**Validado em Windows 11** (VM fora de domínio):

- login pelo QR Code;
- login com senha do SSO + OTP;
- login offline.

**Pendências:**

- Job no Keycloak que retira o usuário do grupo `windows-admin-24h` depois de 24h, para a trilha de auditoria.
- Encerrar a sessão já aberta de uma conta desativada.
- Assinatura de código dos binários.
- Distribuição e monitoramento pelo Fleet.

Histórico de versões: [Releases](../../releases).

## Origem e licença

Derivado do [axioncloud/OIDC-Credential-Provider](https://github.com/axioncloud/OIDC-Credential-Provider), originalmente feito para Azure AD, e adaptado para Keycloak, com correções de segurança e de logon.

Licença [MIT](LICENSE).
