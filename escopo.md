# Escopo — Login Windows 11 via Keycloak (OIDC)

## Objetivo

Criar uma solução que permita que máquinas com **Windows 11** façam login usando o **Keycloak** hospedado em `https://sso.xpto.com.br`, com funcionamento semelhante ao que o **JumpCloud** faz hoje nas máquinas.

O projeto será desenvolvido com apoio de IAs e consiste em um novo tipo de client/agente capaz de:

- **Provisionar a conta do usuário** — qualquer usuário com conta ativa no Keycloak pode logar na máquina.
- **Controlar o nível de permissão** — todos os usuários entram como **usuário comum**, podendo ser elevados a **administrador por 24 horas** quando adicionados a um grupo específico no Keycloak.

---

## Pesquisa de mercado

Não existe uma solução open source única que faça tudo o que o JumpCloud faz no Windows. As peças existem separadamente.

### 1. Login no Windows via OIDC (Credential Provider)

O Keycloak **não possui** um Credential Provider nativo para Windows.

| Solução | Licença | Observação |
| --- | --- | --- |
| [axioncloud/OIDC-Credential-Provider](https://github.com/axioncloud/OIDC-Credential-Provider) | Open source | Login OIDC na tela de logon/lock do Windows 10 (1903+) e 11. **Base mais próxima do objetivo.** Maturidade e manutenção ainda precisam ser validadas. |
| pGina (e forks) | Open source | Credential Provider com plugins (LDAP etc.). Projeto antigo e sem OIDC nativo. |
| privacyIDEA Credential Provider | Open source | Focado em MFA/OTP, não em SSO OIDC. Pode ser usado como segundo fator. |
| Entra ID federado ao Keycloak | Proprietário (licença gratuita) | O Entra delega a autenticação ao Keycloak (SAML/WS-Fed) e o Windows 11 usa *Web sign-in*. Funciona bem, mas cria dependência da Microsoft. |
| Okta Device Access / JumpCloud / Rublon | Pagos | Referências de comportamento esperado. |

### 2. Elevação temporária de privilégio (JIT Admin)

| Solução | Licença | Observação |
| --- | --- | --- |
| [MakeMeAdmin](https://github.com/pseymour/MakeMeAdmin) | Open source | Eleva um usuário comum a administrador por tempo limitado, com remoção automática. Autorização local/AD, sem integração com o Keycloak. |
| Intune EPM / CyberArk EPM | Pagos | Referência de mercado. |

### 3. Gestão da frota (opcional)

- **Fleet (fleetdm) + osquery** — open source, oferece inventário, execução de scripts e MDM básico para Windows. Pode ser usado para distribuir e monitorar o agente.

---

## Arquitetura proposta

```text
Keycloak (sso.xpto.com.br)
  ├─ Client OIDC "windows-login" (Device Code ou Auth Code + PKCE)
  └─ Grupo "windows-admin-24h"  → claim "groups" no token
          │
Windows 11
  ├─ Credential Provider OIDC (fork do axioncloud)
  │    └─ valida o token → cria/atualiza o usuário local (provisionamento JIT)
  │       e sempre adiciona a conta ao grupo "Users"
  └─ Agente (Windows Service em C# ou Go)
       ├─ consulta periodicamente os grupos do usuário no Keycloak
       ├─ se estiver em "windows-admin-24h" → adiciona a "Administrators"
       │   e registra o horário de expiração
       ├─ após 24h (ou remoção do grupo) → remove de "Administrators"
       └─ desativa contas locais de usuários inativos no Keycloak
```

### Pontos de atenção

- **Login offline** — é necessário guardar a credencial em cache no primeiro login. Sem isso, ninguém entra na máquina fora da rede.
- **Expiração das 24h** — a regra deve ser aplicada **pelo agente na máquina**, sem depender só da remoção do grupo no Keycloak. Um processo no Keycloak (ou um job agendado) também deve remover o usuário do grupo após 24h, para manter a trilha de auditoria.
- **Segurança** — o Credential Provider roda como `SYSTEM`. Um bug nele compromete a máquina, então ele exige revisão de código rigorosa e assinatura de código.
- **Conta de emergência** — manter uma conta de administrador local separada, com a senha gerenciada pelo **Windows LAPS** (nativo do Windows 11).

---

## Próximos passos (PoC)

1. Avaliar o código do OIDC-Credential-Provider contra o Keycloak corporativo.
2. Criar o client `windows-login` e o grupo `windows-admin-24h` em um realm de teste.
3. Desenvolver o agente de provisionamento e de elevação temporária.

---

## Referências

- [axioncloud/OIDC-Credential-Provider](https://github.com/axioncloud/OIDC-Credential-Provider)
- [pseymour/MakeMeAdmin](https://github.com/pseymour/MakeMeAdmin)
- [lrowe8/MakeMeAdmin](https://github.com/lrowe8/MakeMeAdmin)
- [privacyIDEA + Keycloak (issue ipms #43)](https://github.com/Alvestrasza/ipms/issues/43)
- [Keycloak](https://www.keycloak.org/)
