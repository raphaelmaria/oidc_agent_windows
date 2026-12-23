# OIDC Agent — elevação temporária e sincronização com o Keycloak

O Credential Provider (DLL) autentica no Keycloak, provisiona a conta local e concede admin no logon.
O **OIDC Agent** (`OIDCAgent.exe`, serviço `OIDCAgent`, roda como `LocalSystem`) garante o resto da regra:

| Situação | Quem age | Ação |
| --- | --- | --- |
| Logon de usuário no grupo `windows-admin-24h` | DLL | Adiciona a Administradores e grava a expiração (agora + 24h). Logar de novo **não** estende uma concessão ainda válida. |
| Logon de usuário fora do grupo | DLL | Remove de Administradores, se estiver lá. |
| Concessão expirou | Agente | Remove de Administradores — **mesmo sem rede** (regra aplicada na máquina). |
| Conta gerenciada é admin sem concessão registrada | Agente | Remove de Administradores. |
| Usuário removido do grupo no Keycloak antes das 24h | Agente | Remove de Administradores no próximo ciclo. |
| Usuário desabilitado/excluído no Keycloak | Agente | Remove admin e **desativa** a conta local. |
| Usuário reativado no Keycloak | Agente / DLL | Reativa a conta (a DLL também reativa no logon, pois o Keycloak acabou de autenticar). |

O agente só mexe em contas com o marcador `Provisioned by OIDC Credential Provider` (comentário da conta).
A conta de emergência gerenciada pelo **Windows LAPS** e qualquer outra conta local ficam intactas.

Ciclo: na partida do serviço, a cada `IntervalMinutes` (padrão 15) e ~20 s após cada logon/desbloqueio.
Se o Keycloak estiver fora, o ciclo aplica só as regras locais; erro de rede/HTTP **nunca** desativa conta.

## Contrato DLL ↔ agente

`HKLM\SOFTWARE\OIDCCredentialProvider\ManagedAccounts\<conta local>` (ACL: SYSTEM controle total,
Administradores só leitura — um admin temporário não consegue empurrar a própria expiração):

| Valor | Tipo | Conteúdo |
| --- | --- | --- |
| `KeycloakUsername` | SZ | `preferred_username` vinculado |
| `LastLogon` | QWORD | FILETIME UTC do último logon OIDC |
| `AdminGrantedAt` / `AdminExpiresAt` | QWORD | início e fim da concessão |
| `DisabledByAgent` | DWORD | 1 = conta desativada pelo agente |

Código compartilhado: [include/ManagedAccounts.h](../include/ManagedAccounts.h), [src/ManagedAccounts.cpp](../src/ManagedAccounts.cpp).

## Configuração (`HKLM\SOFTWARE\OIDCCredentialProvider\Agent`)

| Valor | Padrão | |
| --- | --- | --- |
| `ClientId` (SZ) | `windows-agent` | client do agente no Keycloak (MSI: `AGENTCLIENTID`) |
| `AdminGroupName` (SZ) | `windows-admin-24h` | |
| `AdminElevationHours` (DWORD) | 24 | teto de validade aceito para uma concessão |
| `IntervalMinutes` (DWORD) | 15 | |
| `DisableInactiveAccounts` (DWORD) | 1 | 0 = só remove admin, não desativa a conta |
| `KeycloakChecks` (DWORD) | 1 | 0 = só regras locais |

Secret: `HKLM\SOFTWARE\OIDCCredentialProvider\Secrets\AgentClientSecret` (MSI: `AGENTCLIENTSECRET`).
Authority: reaproveita `Configuration\Authority` da DLL.

> `AdminElevationHours` do agente deve bater com `authentication.adminElevationHours` do `settings.json`.

## Keycloak (realm `xpto`)

1. **Client `windows-agent`** (separado do `windows-login`, princípio do menor privilégio):
   - Client authentication: **ON**; Standard flow / Direct access / Device grant: **OFF**
   - **Service accounts roles: ON**
   - Aba *Service account roles* → *Assign role* → filtro por clients → `realm-management` → **`view-users`**
     (só leitura; inclui `query-groups`/`query-users`).
2. **Grupo `windows-admin-24h`** no nível raiz do realm.
3. **Expiração no lado do Keycloak** (escopo: trilha de auditoria): um job agendado deve remover do grupo
   quem está lá há mais de 24h. Sem isso, quem continua no grupo ganha uma nova janela de 24h ao logar
   de novo depois da expiração. Ver "Pendências".
4. No client `windows-login`, mapper **Group Membership** `groups` no access token
   (com ou sem *Full group path* — a DLL aceita `windows-admin-24h` e `/windows-admin-24h`).

## Instalação

```powershell
msiexec /i OIDCCredentialProvider.msi /qn /l*v install.log `
  AUTHORITY="https://sso.xpto.com.br/realms/xpto" CLIENTID="windows-login" CLIENTSECRET="<...>" `
  AGENTCLIENTID="windows-agent" AGENTCLIENTSECRET="<...>"
```

O MSI instala `bin\OIDCAgent.exe`, registra e inicia o serviço `OIDCAgent` (automático), e cria a
origem de eventos `OIDCAgent` no log *Application*.

## Testes na máquina

```powershell
# prompt elevado
& "C:\Program Files\OIDC Credential Provider\bin\OIDCAgent.exe" --status   # estado das contas
& "C:\Program Files\OIDC Credential Provider\bin\OIDCAgent.exe" --once     # roda um ciclo agora (para o serviço antes: sc stop OIDCAgent)
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='OIDCAgent'} -MaxEvents 20
```

Roteiro mínimo:

1. Usuário fora do grupo loga → `--status` mostra `Admin: não`, vínculo com o usuário do Keycloak.
2. Adiciona ao grupo, loga de novo → `Admin: sim`, `Admin expira` = +24h.
3. Para simular a expiração, como SYSTEM (`psexec -s -i powershell`), reduza `AdminExpiresAt`, rode `--once` → removido.
4. Remove do grupo no Keycloak antes das 24h, `--once` → removido.
5. Desabilita o usuário no Keycloak, `--once` → conta local `inativa`; reabilita → `--once` → `ativa`.
6. Desconecta a rede com uma concessão vencida, `--once` → ainda remove (regra local).

## Pendências / limitações conhecidas

- **Build não validado**: o código foi escrito sem toolchain Windows disponível; rodar `.\build.ps1 -BuildInstaller`.
- Desativar a conta não derruba uma sessão já aberta (só impede novo logon). Avaliar `WTSLogoffSession` como opção.
- Job no Keycloak para remover do grupo após 24h (ex.: script com a Admin API agendado, ou event listener).
- Um administrador da máquina (inclusive o temporário) pode parar o serviço; isso é inerente ao nível de
  privilégio concedido. Monitorar o estado do serviço via Fleet/osquery.
- **Login offline**: resolvido com o login pela senha do SSO (seção abaixo). Só funciona para quem já
  entrou com senha, com rede, pelo menos uma vez naquela máquina.

## Login com a senha do SSO

O tile tem os campos usuário e senha:

| Situação | O que acontece |
| --- | --- |
| Senha preenchida, Keycloak acessível | A DLL valida no Keycloak (`grant_type=password`). Se aceitar, a senha da conta local passa a ser a senha do SSO. |
| Senha preenchida, Keycloak inacessível (erro de rede/TLS) | Login offline: o Windows confere a senha da conta local (a do SSO no último login online). Nada é alterado na conta: sem reativação, sem admin. |
| Senha em branco | QR Code (device flow), como antes. A conta volta a usar uma senha gerenciada aleatória. |
| Keycloak recusa (senha errada, conta desabilitada, ação pendente) | O tile mostra a descrição do Keycloak. **Não** há login offline nesse caso. |

- A senha do SSO **não é guardada** na máquina. Quando a conta passa a seguir a senha do SSO, a senha gerenciada (LSA secret) é apagada.
- Saindo do QR Code para a senha, a troca é uma *mudança* de senha (preserva DPAPI). Se a senha do SSO foi trocada no Keycloak, ou o usuário entrou pelo QR Code depois de usar a senha, a DLL não conhece a senha anterior e faz um *reset*: dados protegidos por DPAPI do usuário (senhas salvas em navegador/apps) são perdidos.
- Se a política de senha local do Windows recusar a senha do SSO, a conta segue com a senha gerenciada (só funciona online).
- Keycloak: no client `windows-login`, ligar **Direct access grants**. Esse fluxo não passa pelo MFA web.
- OTP: o tile tem o campo "Código OTP". Para contas com OTP, o fluxo *direct grant* do Keycloak exige o código junto com a senha (enviado como `otp` e `totp`); sem ele a resposta é `invalid_grant: Invalid user credentials`, a mesma de senha errada. O OTP só é pedido no login online; offline vale só a senha local.
- Configuração: `authentication.passwordLogin` no `settings.json` ou `HKLM\SOFTWARE\OIDCCredentialProvider\Configuration\PasswordLogin` (DWORD, `0` desliga e o tile volta a ser só QR Code).
