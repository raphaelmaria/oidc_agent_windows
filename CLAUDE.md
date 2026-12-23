# Contexto do projeto — Login Windows 11 via Keycloak (OIDC)

Meta: substituir o JumpCloud no login das máquinas Windows 11 da XPTO pelo Keycloak
`https://sso.xpto.com.br/realms/xpto`. Escopo completo em [escopo.md](escopo.md).

## Componentes

| Componente | Onde | Papel |
| --- | --- | --- |
| Credential Provider (DLL COM, roda no LogonUI como SYSTEM) | `src/`, `include/`, `OIDCCredentialProvider.vcxproj` | Device flow (RFC 8628) no Keycloak, provisiona a conta local JIT com senha aleatória guardada em LSA secret, concede admin no logon se o token tiver o grupo `windows-admin-24h` |
| OIDC Agent (serviço `OIDCAgent`, LocalSystem) | `agent/`, `OIDCAgent.vcxproj` | Revoga o admin após 24h (offline também), demove quem saiu do grupo, desativa contas de usuários inativos no Keycloak. Doc: [docs/AGENTE_OIDC.md](docs/AGENTE_OIDC.md) |
| Contrato compartilhado | `include/ManagedAccounts.h`, `src/ManagedAccounts.cpp` | Registro `HKLM\SOFTWARE\OIDCCredentialProvider\ManagedAccounts\<conta>`; compilado nos dois projetos, **sem** pch |
| Test app (WebView2) | `OIDCCredentialProviderTestApp.vcxproj` | Opcional |
| Instalador | `Product.wxs` (WiX 6) | Propriedades `AUTHORITY`, `CLIENTID`, `CLIENTSECRET`, `AGENTCLIENTID`, `AGENTCLIENTSECRET` |

Origem: fork do `axioncloud/OIDC-Credential-Provider` (era Azure AD, não funcionava). Correções de
segurança/Keycloak documentadas em [docs/REVISAO_WINDOWS11_KEYCLOAK_SEGURANCA.md](docs/REVISAO_WINDOWS11_KEYCLOAK_SEGURANCA.md).

## Keycloak

- `windows-login`: confidencial, Device Authorization Grant ON, mapper `groups` no access token.
- `windows-agent`: confidencial, só Service Accounts, role `realm-management/view-users`.
- Grupo `windows-admin-24h` na raiz. Claim pode vir como `windows-admin-24h` ou `/windows-admin-24h`.

## Regras de trabalho

- Build só no Windows: `.\build.ps1 -BuildInstaller` (VS 2022 Build Tools, WiX 6). Na máquina Linux de
  desenvolvimento não há toolchain Windows — código C++ precisa ser validado no Windows/CI.
- Secrets nunca no repositório nem no `settings.json`: vão para `HKLM\SOFTWARE\OIDCCredentialProvider\Secrets` (ACL SYSTEM/Admins).
- Grupos locais sempre por SID (`S-1-5-32-544`/`545`): Windows em pt-BR usa "Administradores".
- Só alterar contas com o comentário `Provisioned by OIDC Credential Provider`; a conta de emergência é do Windows LAPS.
- Docs e mensagens ao usuário em pt-BR; código e comentários em inglês.

## Estado (2026-12-18)

Feito: DLL funcional (device flow, JIT, elevação no logon); agente escrito e integrado ao build/MSI.
Build validado no Windows (VS 2022 Build Tools + WiX 6). Login por QR Code validado na VM de teste.
Login com a senha do SSO + offline implementado (ver docs/AGENTE_OIDC.md), em teste.
Pendente: job no Keycloak que tira do grupo após 24h; logoff de sessão aberta de conta desativada;
assinatura de código; distribuição via Fleet; `upgradeCode` real no version.json.

Na serialização para o LSA, os `Buffer` dos UNICODE_STRING são *offsets* relativos ao início do buffer
e o pacote é Negotiate (Kerberos sozinho falha com conta local fora de domínio: 0xC000005E).
