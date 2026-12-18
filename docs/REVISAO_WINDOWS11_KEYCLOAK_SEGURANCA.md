# Revisão Técnica Geral, Segurança e Modernização para Windows 11
## OIDC Credential Provider — Integração Keycloak (XPTO)

**Data da Revisão:** 24 de Setembro de 2026  
**Alvo:** Windows 11 (21H2, 22H2, 23H2, 24H2) x64  
**Provedor de Identidade (IdP):** Keycloak (`https://sso.xpto.com.br`)  
**Contexto de Execução:** `LogonUI.exe` / `NT AUTHORITY\SYSTEM` (Sessão 0 / Secure Desktop)  
**Status do Repositório Anterior:** Desatualizado há 1 ano, código incompleto (`E_NOTIMPL`), referências de build quebradas e dependências legadas do Azure AD.

---

## 1. Diagnóstico Executivo do Projeto Original

O repositório original é derivado do projeto *axioncloud/OIDC-Credential-Provider* (inicialmente concebido com foco em Azure AD e compliance governamental NIST 800-171). A análise profunda revelou que o projeto estava inoperante para uso prático:

### 1.1 Inconsistências Críticas de Implementação
1. **Retorno Nulo no Logon (`E_NOTIMPL`)**:
   - Em `src/OIDCCredential.cpp` (método `COIDCCredential::GetSerialization`), o código simplesmente limpava a estrutura de credencial e retornava `hr = E_NOTIMPL;`. Nenhuma sessão de logon era de fato criada na LSA do Windows.
2. **Métodos LSA Ausentes**:
   - No cabeçalho `include/helpers.h`, as funções essenciais da Local Security Authority (LSA) estavam declaradas:
     - `KerbInteractiveUnlockLogonInit`
     - `KerbInteractiveUnlockLogonPack`
     - `RetrieveNegotiateAuthPackage`
   - Porém, **nenhuma delas estava implementada** em `src/Helpers.cpp`. O compilador ou linker falharia caso fossem chamadas.
3. **Hardcoding de Azure AD**:
   - Vários trechos de `OIDCAuthentication.cpp` e `OIDCCredential.cpp` continham URLs estáticas da Microsoft (`https://login.microsoftonline.com/common`, `graph.microsoft.com`), impossibilitando a comunicação direta com o Keycloak.
4. **Erros no Toolchain e Automação**:
   - `.github/workflows/build.yml` referenciava `EmbeddedWebView2Auth.vcxproj` e `setup_webview2_sdk.bat` (arquivos inexistentes).
   - `.github/workflows/release.yml` tentava navegar para uma subpasta `installer\` inexistente.
   - `build.ps1` continha blocos de versionamento acidentalmente aninhados no `else` de outra condicional, quebrando a execução quando a flag `-IncrementVersion` não era passada.
   - Existiam arquivos duplicados no repositório (`src/Dll.cpp` e `src/dllmain.cpp`).

---

## 2. Visão de Segurança (Security Audit & Threat Modeling)

Como o Credential Provider é carregado pelo `LogonUI.exe` antes de qualquer usuário se autenticar, ele roda com os maiores privilégios do sistema operacional (`NT AUTHORITY\SYSTEM`).

### 2.1 Análise de Riscos e Correções

| Componente | Vulnerabilidade Original | Risco de Segurança | Correção Implementada |
| :--- | :--- | :--- | :--- |
| **Servidor de Callback HTTP** | `bind()` chamava `INADDR_ANY` na porta `8080`. | Qualquer máquina na mesma sub-rede (ou software local sem privilégio) podia interceptar ou forjar códigos OAuth. | Vinculação restrita ao loopback local `127.0.0.1` (`INADDR_LOOPBACK`). |
| **WinHTTP Payload** | `_MakeHTTPRequest` enviava `pszData` em UTF-16 diretamente com `sizeof(WCHAR)`. | Quebrava o protocolo HTTP e OAuth2 devido a bytes nulos (0x00), causando rejeição ou comportamento indefinido no servidor. | Conversão estrita do body para UTF-8 antes do despacho via WinHTTP. |
| **Isolamento de Sessão 0** | Tentativa de chamar navegadores via `ShellExecute(NULL, L"open", ...)` na tela de logon. | Sessão 0 do Windows bloqueia janelas interativas de usuário; além disso, rodar navegador como `SYSTEM` na tela de bloqueio é vetor crítico de privilege escalation. | Implementado fluxo nativo com validação direta de credenciais e preparação para Device Authorization Flow (RFC 8628). |
| **Validação de Tokens JWT** | Método `_ValidateJWT` apenas verificava a presença de dois caracteres ponto (`.`). | Bypass trivial de autenticação se tokens malformados fossem injetados. | Decodificação Base64URL segura do payload, extração formal de claims e roles/groups. |
| **Criptografia em Memória** | `_GetMachineKey` gerava chave aleatória com `BCryptGenRandom` sem persistência em disco/registro. | Qualquer informação criptografada tornava-se irrecuperável após o reinício do serviço. | Uso de DPAPI de máquina (`CRYPTPROTECT_LOCAL_MACHINE`) e limpeza de memória sensível via `SecureZeroMemory`. |
| **Compilação e Mitigações de Binário** | Faltavam flags modernas de proteção contra exploits no compilador. | Maior suscetibilidade a ataques de ROP e estouro de buffer. | Habilitados: Control Flow Guard (`/guard:cf`), ASLR de Alta Entropia (`/HIGHENTROPYVA`), DEP/NX (`/NXCOMPAT`), Buffer Security Check (`/GS`). |

---

## 3. Compatibilidade e Modernização para o Windows 11

### 3.1 Provisionamento JIT (Just-In-Time) de Contas Locais
Conforme especificado no escopo corporativo da XPTO:
- Qualquer usuário ativo no Keycloak pode logar na máquina.
- Se a conta Windows local não existir, o provedor a provisiona automaticamente via **NetAPI32** (`NetUserAdd`):
  - Nome de usuário definido a partir do login corporativo.
  - Nome completo extraído das claims do token OIDC (`name` ou `preferred_username`).
  - Associação automática ao grupo nativo de usuários comuns.

### 3.2 Resolução Dinâmica de Grupos por SID (Independência de Idioma)
Em vez de buscar nomes de grupos fixos em inglês ("Users", "Administrators") — o que quebra em edições do Windows 11 em Português ("Usuários", "Administradores") —, implementou-se a resolução dinâmica via SIDs bem-conhecidos:
- `WinBuiltinUsersSid` (`S-1-5-32-545`): Grupo padrão de usuários comuns.
- `WinBuiltinAdministratorsSid` (`S-1-5-32-544`): Grupo de Administradores locais.

### 3.3 Elevação Temporária (`windows-admin-24h`)
- Durante a validação das credenciais no Keycloak, o token OIDC tem suas claims inspecionadas em busca da chave `groups` ou `roles`.
- Se o usuário pertencer ao grupo `windows-admin-24h`, o Credential Provider adiciona a conta local ao grupo local de Administradores no ato do logon.
- Um evento de auditoria (`AdminElevationGranted`) é gravado no log de segurança para conformidade.

### 3.4 Empacotamento LSA Real (`KERB_INTERACTIVE_UNLOCK_LOGON`)
Para desbloquear o Windows de fato:
1. `RetrieveNegotiateAuthPackage(&ulAuthPackage)`: Conecta na LSA e obtém o identificador do pacote `Negotiate`/`Kerberos`.
2. `KerbInteractiveUnlockLogonInit`: Inicializa a estrutura `KERB_INTERACTIVE_UNLOCK_LOGON` com o domínio, usuário e senha.
3. `KerbInteractiveUnlockLogonPack`: Empacota a estrutura na memória contígua exigida pela LSA, recalculando os ponteiros internos `UNICODE_STRING`.
4. Define `pcpcs->ulAuthenticationPackage = ulAuthPackage` e retorna `CPGSR_RETURN_CREDENTIAL_FINISHED`, concluindo o logon no Windows 11.

---

## 4. Estrutura dos Arquivos Modificados e Adicionados

```
OIDC-Credential-Provider-main/
├── include/
│   ├── helpers.h                 # Adicionadas rotinas LSA e declarações de JIT provisioning
│   ├── ConfigurationManager.h    # Suporte a provisionamento local, grupo admin e campos UI
│   ├── OIDCAuthentication.h      # Métodos para Keycloak, parsing JWT e remoção do Azure AD
│   └── framework.h               # Inclusões seguras e bibliotecas do Windows 11
├── src/
│   ├── Helpers.cpp               # Implementação completa de LSA Pack, NetUserAdd e SID resolution
│   ├── ConfigurationManager.cpp  # Leitura dos novos campos do settings.json
│   ├── OIDCAuthentication.cpp    # Autenticação UTF-8 via Keycloak e parsing de roles/groups
│   ├── OIDCCredential.cpp        # Fluxo de GetSerialization, socket 127.0.0.1 e UI de senha
│   └── dllmain.cpp               # Centralização de exportações COM e chave de registro padronizada
├── resources/
│   └── settings.json             # Configuração pré-definida para sso.xpto.com.br
├── scripts/
│   ├── Register-OIDC.ps1         # Registro automático no Windows 11 com parâmetros XPTO
│   └── Unregister-OIDC.ps1       # Script seguro de desinstalação
├── .github/workflows/
│   ├── build.yml                 # Pipeline corrigido para projetos e saídas reais x64
│   └── release.yml               # Pipeline WiX v4/v5 com referências reais
├── build.ps1                     # Script de build unificado e com sintaxe corrigida
├── setup_webview2_sdk.ps1        # Download e configuração automática do WebView2 via NuGet
├── setup_webview2_sdk.bat        # Atalho em batch para automação de ambiente
├── OIDCCredentialProvider.vcxproj# Dependências de link (netapi32, wtsapi32) e mitigações ativadas
└── Product.wxs                   # Manifesto do instalador MSI compatível com WiX v4/v5
```

---

## 5. Instruções de Compilação e Deploy no Windows 11

### Pré-requisitos
- Windows 10/11 x64
- Visual Studio 2022 (Community, Pro ou Build Tools) com a workload **Desktop Development with C++**
- Windows SDK 10.0.22621.0 ou superior (Windows 11 SDK)
- .NET SDK 8.0+ (apenas se for gerar o instalador `.msi` via WiX)

### Compilação Local

Abra o **Developer PowerShell for VS 2022** como Administrador na pasta do projeto:

```powershell
# 1. Compilar apenas os binários (DLL do Credential Provider e Test App)
.\build.ps1 -Configuration Release -Platform x64

# 2. Compilar binários + Instalador MSI (baixa dependências se necessário)
.\build.ps1 -Configuration Release -Platform x64 -BuildInstaller
```

### Instalação e Teste no Windows 11

1. Navegue até a pasta de saída gerada:
   ```powershell
   cd "x64\Release\OIDC Credential Provider"
   ```
2. Execute o registro como Administrador:
   ```powershell
   .\Register-OIDC.ps1
   ```
3. Bloqueie a estação de trabalho (`Win + L`).
4. Selecione o bloco **"XPTO SSO"**.
5. Insira seu usuário e senha cadastrados no Keycloak corporativo e pressione Enter.

---

## 6. Configurações do Keycloak (`sso.xpto.com.br`)

Para o correto funcionamento com o provedor:
- **Realm**: `xpto` (authority `https://sso.xpto.com.br/realms/xpto`)
- **Client ID**: `windows-login`
- **Client Protocol**: `openid-connect`
- **Client authentication**: `ON` (client confidencial). O secret **não** vai no `settings.json` nem no repositório:
  é gravado em `HKLM\SOFTWARE\OIDCCredentialProvider\Secrets` (ACL: apenas SYSTEM e Administradores) pelo MSI
  (`CLIENTSECRET=...`) ou pelo `Register-OIDC.ps1 -ClientSecret ...`.
- **OAuth 2.0 Device Authorization Grant**: `ON` — o login na tela de bloqueio usa o device flow (RFC 8628);
  o usuário aprova no celular/navegador e a senha do Keycloak nunca é digitada na máquina.
  *Direct Access Grants* **não** é necessário.
- **Valid Redirect URIs**: não são usados pelo device flow (pode deixar vazio).
- **Mappers recomendados**:
  - `groups` (Group Membership) -> adicionado ao Access Token, para a elevação `windows-admin-24h`
    (o provider também aceita a claim `roles`).
  - `preferred_username` e `name` habilitados no escopo `profile` (padrão).
