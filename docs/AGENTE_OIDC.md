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
- **Login offline ainda não resolvido**: o tile usa device flow (exige rede) e a senha local é gerenciada
  (o usuário não a conhece), então fora da rede o usuário OIDC não entra. Fica para a próxima etapa.
