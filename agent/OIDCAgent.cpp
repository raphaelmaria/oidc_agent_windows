//
// OIDC Agent - Windows service that keeps the local accounts created by the OIDC Credential Provider
// in line with Keycloak.
//
// Every cycle (default 15 min, at service start and right after each user logon) it:
//   1. Revokes local Administrator rights whose time-limited grant has expired. This runs even when
//      Keycloak is unreachable, so the 24h rule holds offline.
//   2. Removes Administrator rights from managed accounts that have no valid grant at all.
//   3. When Keycloak is reachable, for each managed account bound to a Keycloak user:
//        - user deleted or disabled in Keycloak -> disables the local account and removes admin rights
//        - user active again                     -> re-enables an account the agent had disabled
//        - user no longer in the admin group     -> removes admin rights before the 24h are over
//
// Only accounts carrying the provisioning marker of the Credential Provider are ever touched:
// the LAPS-managed emergency admin and any other local account are left alone.
//
// Usage:
//   OIDCAgent.exe            run as the Windows service (installed by the MSI)
//   OIDCAgent.exe --once     run one cycle in the console (elevated prompt), for testing
//   OIDCAgent.exe --status   list the managed accounts and their state
//
#include <windows.h>
#include <wtsapi32.h>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <string>
#include <vector>

#include "../include/ManagedAccounts.h"
#include "KeycloakClient.h"

#pragma comment(lib, "advapi32.lib")

#define AGENT_SERVICE_NAME L"OIDCAgent"
#define AGENT_EVENT_SOURCE L"OIDCAgent"
#define AGENT_CONFIG_KEY L"SOFTWARE\\OIDCCredentialProvider\\Agent"
#define PROVIDER_CONFIG_KEY L"SOFTWARE\\OIDCCredentialProvider\\Configuration"
#define PROVIDER_SECRETS_KEY L"SOFTWARE\\OIDCCredentialProvider\\Secrets"

namespace
{
    SERVICE_STATUS_HANDLE g_hStatus = nullptr;
    SERVICE_STATUS g_status = {};
    HANDLE g_hStopEvent = nullptr;
    HANDLE g_hWakeEvent = nullptr;
    bool g_console = false;

    // ---------------------------------------------------------------- logging

    void Log(WORD type, const std::wstring& message)
    {
        if (g_console)
        {
            const wchar_t* tag = type == EVENTLOG_ERROR_TYPE ? L"ERRO " : type == EVENTLOG_WARNING_TYPE ? L"AVISO" : L"INFO ";
            fwprintf(stdout, L"[%s] %s\n", tag, message.c_str());
            fflush(stdout);
        }
        HANDLE hLog = RegisterEventSourceW(nullptr, AGENT_EVENT_SOURCE);
        if (hLog)
        {
            LPCWSTR strings[1] = { message.c_str() };
            ReportEventW(hLog, type, 0, 1000, nullptr, 1, 0, strings, nullptr);
            DeregisterEventSource(hLog);
        }
    }

    std::wstring FormatFileTime(ULONGLONG ft)
    {
        if (ft == 0) return L"-";
        FILETIME utc = { (DWORD)(ft & 0xFFFFFFFF), (DWORD)(ft >> 32) };
        FILETIME local;
        SYSTEMTIME st;
        FileTimeToLocalFileTime(&utc, &local);
        FileTimeToSystemTime(&local, &st);
        wchar_t buf[64];
        swprintf_s(buf, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
        return buf;
    }

    // ---------------------------------------------------------------- configuration

    std::wstring RegString(PCWSTR subKey, PCWSTR name, const std::wstring& fallback)
    {
        wchar_t buffer[1024];
        DWORD cb = sizeof(buffer);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, subKey, name, RRF_RT_REG_SZ, nullptr, buffer, &cb) == ERROR_SUCCESS && buffer[0])
        {
            std::wstring value = buffer;
            SecureZeroMemory(buffer, sizeof(buffer));
            return value;
        }
        return fallback;
    }

    DWORD RegDword(PCWSTR subKey, PCWSTR name, DWORD fallback)
    {
        DWORD value = 0, cb = sizeof(value);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, subKey, name, RRF_RT_REG_DWORD, nullptr, &value, &cb) == ERROR_SUCCESS)
        {
            return value;
        }
        return fallback;
    }

    struct AgentConfig
    {
        std::wstring authority;
        std::wstring clientId;
        std::wstring clientSecret;
        std::wstring adminGroup;
        DWORD elevationHours = 24;
        DWORD intervalMinutes = 15;
        bool disableInactive = true;
        bool keycloakChecks = true;

        void Load()
        {
            authority = RegString(PROVIDER_CONFIG_KEY, L"Authority", L"");
            clientId = RegString(AGENT_CONFIG_KEY, L"ClientId", L"windows-agent");
            clientSecret = RegString(PROVIDER_SECRETS_KEY, L"AgentClientSecret", L"");
            adminGroup = RegString(AGENT_CONFIG_KEY, L"AdminGroupName", L"windows-admin-24h");
            elevationHours = RegDword(AGENT_CONFIG_KEY, L"AdminElevationHours", 24);
            intervalMinutes = RegDword(AGENT_CONFIG_KEY, L"IntervalMinutes", 15);
            disableInactive = RegDword(AGENT_CONFIG_KEY, L"DisableInactiveAccounts", 1) != 0;
            keycloakChecks = RegDword(AGENT_CONFIG_KEY, L"KeycloakChecks", 1) != 0;
            if (elevationHours == 0 || elevationHours > 24 * 7) elevationHours = 24;
            if (intervalMinutes < 1) intervalMinutes = 1;
            if (intervalMinutes > 24 * 60) intervalMinutes = 24 * 60;
        }

        ~AgentConfig()
        {
            if (!clientSecret.empty()) SecureZeroMemory(&clientSecret[0], clientSecret.size() * sizeof(wchar_t));
        }
    };

    bool InAdminGroup(const KeycloakUser& user, const std::wstring& group)
    {
        std::wstring rootPath = L"/" + group;
        for (size_t i = 0; i < user.groupNames.size(); ++i)
        {
            if (_wcsicmp(user.groupNames[i].c_str(), group.c_str()) == 0) return true;
            if (_wcsicmp(user.groupPaths[i].c_str(), rootPath.c_str()) == 0) return true;
            if (_wcsicmp(user.groupPaths[i].c_str(), group.c_str()) == 0) return true;
        }
        return false;
    }

    // ---------------------------------------------------------------- reconciliation

    void Revoke(const std::wstring& account, const std::wstring& reason)
    {
        HRESULT hr = ManagedAccounts::RevokeAdmin(account.c_str());
        if (SUCCEEDED(hr))
        {
            Log(EVENTLOG_INFORMATION_TYPE, L"AdminElevationRevoked: '" + account + L"' removido de Administradores (" + reason + L")");
        }
        else
        {
            wchar_t buf[32];
            swprintf_s(buf, L"0x%08X", (unsigned)hr);
            Log(EVENTLOG_ERROR_TYPE, L"Falha ao remover '" + account + L"' de Administradores: " + buf);
        }
    }

    void RunCycle()
    {
        AgentConfig config;
        config.Load();

        std::vector<ManagedAccounts::Record> records;
        HRESULT hr = ManagedAccounts::EnumerateProvisioned(records);
        if (FAILED(hr))
        {
            Log(EVENTLOG_ERROR_TYPE, L"Não foi possível listar as contas locais gerenciadas");
            return;
        }

        // Keycloak is optional for the cycle: the local expiry is enforced either way
        KeycloakClient keycloak;
        bool keycloakOk = false;
        if (!config.keycloakChecks)
        {
            // disabled by policy
        }
        else if (config.authority.empty() || config.clientSecret.empty())
        {
            Log(EVENTLOG_WARNING_TYPE, L"Verificação no Keycloak desativada: configure Authority e o secret AgentClientSecret. Apenas a expiração local está sendo aplicada.");
        }
        else if (!records.empty())
        {
            keycloakOk = keycloak.Configure(config.authority, config.clientId, config.clientSecret) && keycloak.Authenticate();
            if (!keycloakOk)
            {
                Log(EVENTLOG_WARNING_TYPE, L"Keycloak indisponível neste ciclo (" + keycloak.LastError() + L"). Apenas a expiração local está sendo aplicada.");
            }
        }

        const ULONGLONG maxGrant = (ULONGLONG)config.elevationHours * ManagedAccounts::kTicksPerHour;
        const ULONGLONG slack = 5ULL * 60 * 10000000ULL; // 5 min

        for (const auto& record : records)
        {
            const std::wstring& account = record.localAccount;
            const ULONGLONG now = ManagedAccounts::NowFileTime();
            bool isAdmin = ManagedAccounts::IsLocalAdmin(account.c_str());

            // 1 + 2: local rules, independent of Keycloak
            if (isAdmin)
            {
                if (record.adminExpiresAt == 0)
                {
                    Revoke(account, L"sem concessão registrada");
                    isAdmin = false;
                }
                else if (now >= record.adminExpiresAt)
                {
                    Revoke(account, L"concessão expirou em " + FormatFileTime(record.adminExpiresAt));
                    isAdmin = false;
                }
                else if (record.adminGrantedAt == 0 || record.adminExpiresAt - record.adminGrantedAt > maxGrant + slack)
                {
                    Revoke(account, L"concessão maior que " + std::to_wstring(config.elevationHours) + L"h");
                    isAdmin = false;
                }
            }
            else if (record.adminExpiresAt != 0)
            {
                // Removed from Administrators by someone else: drop the stale grant
                ManagedAccounts::RevokeAdmin(account.c_str());
            }

            // 3: Keycloak state
            if (!keycloakOk || record.keycloakUsername.empty())
            {
                continue;
            }
            KeycloakUser user;
            LookupResult result = keycloak.GetUser(record.keycloakUsername, user);
            if (result == LookupResult::Error)
            {
                Log(EVENTLOG_WARNING_TYPE, L"Não foi possível consultar '" + record.keycloakUsername + L"' no Keycloak: " + keycloak.LastError());
                continue;
            }

            bool active = (result == LookupResult::Found) && user.enabled;
            if (!active)
            {
                if (isAdmin)
                {
                    Revoke(account, L"usuário inativo no Keycloak");
                }
                if (config.disableInactive && !ManagedAccounts::IsAccountDisabled(account.c_str()))
                {
                    if (SUCCEEDED(ManagedAccounts::SetDisabledByAgent(account.c_str(), true)))
                    {
                        Log(EVENTLOG_WARNING_TYPE, L"LocalAccountDisabled: '" + account + L"' desativada (usuário '" + record.keycloakUsername +
                            (result == LookupResult::NotFound ? L"' não existe mais no Keycloak)" : L"' está desabilitado no Keycloak)"));
                    }
                }
                continue;
            }

            if (record.disabledByAgent)
            {
                if (SUCCEEDED(ManagedAccounts::SetDisabledByAgent(account.c_str(), false)))
                {
                    Log(EVENTLOG_INFORMATION_TYPE, L"LocalAccountEnabled: '" + account + L"' reativada (usuário ativo no Keycloak)");
                }
            }

            if (isAdmin && !InAdminGroup(user, config.adminGroup))
            {
                Revoke(account, L"removido do grupo " + config.adminGroup + L" no Keycloak");
            }
        }
    }

    void PrintStatus()
    {
        std::vector<ManagedAccounts::Record> records;
        if (FAILED(ManagedAccounts::EnumerateProvisioned(records)))
        {
            fwprintf(stderr, L"Falha ao listar contas (execute em um prompt elevado)\n");
            return;
        }
        fwprintf(stdout, L"%-20s %-28s %-6s %-9s %-17s %-17s\n", L"Conta local", L"Usuário Keycloak", L"Admin", L"Status", L"Último logon", L"Admin expira");
        for (const auto& r : records)
        {
            fwprintf(stdout, L"%-20s %-28s %-6s %-9s %-17s %-17s\n",
                     r.localAccount.c_str(),
                     r.keycloakUsername.empty() ? L"(sem vínculo)" : r.keycloakUsername.c_str(),
                     ManagedAccounts::IsLocalAdmin(r.localAccount.c_str()) ? L"sim" : L"não",
                     ManagedAccounts::IsAccountDisabled(r.localAccount.c_str()) ? L"inativa" : L"ativa",
                     FormatFileTime(r.lastLogon).c_str(),
                     FormatFileTime(r.adminExpiresAt).c_str());
        }
        if (records.empty())
        {
            fwprintf(stdout, L"Nenhuma conta provisionada pelo OIDC Credential Provider.\n");
        }
    }

    // ---------------------------------------------------------------- service plumbing

    void SetState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0)
    {
        static DWORD checkpoint = 1;
        g_status.dwCurrentState = state;
        g_status.dwWin32ExitCode = exitCode;
        g_status.dwWaitHint = waitHint;
        g_status.dwControlsAccepted = (state == SERVICE_START_PENDING)
            ? 0
            : SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
        g_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
        SetServiceStatus(g_hStatus, &g_status);
    }

    DWORD WINAPI ServiceHandler(DWORD control, DWORD eventType, LPVOID, LPVOID)
    {
        switch (control)
        {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            SetState(SERVICE_STOP_PENDING, NO_ERROR, 10000);
            SetEvent(g_hStopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_SESSIONCHANGE:
            // A new logon may have just produced (or should have just lost) an admin grant
            if (eventType == WTS_SESSION_LOGON || eventType == WTS_SESSION_UNLOCK)
            {
                SetEvent(g_hWakeEvent);
            }
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
        }
    }

    void WINAPI ServiceMain(DWORD, LPWSTR*)
    {
        g_hStatus = RegisterServiceCtrlHandlerExW(AGENT_SERVICE_NAME, ServiceHandler, nullptr);
        if (!g_hStatus)
        {
            return;
        }
        g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        SetState(SERVICE_START_PENDING, NO_ERROR, 3000);

        g_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        g_hWakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!g_hStopEvent || !g_hWakeEvent)
        {
            SetState(SERVICE_STOPPED, GetLastError());
            return;
        }
        SetState(SERVICE_RUNNING);
        Log(EVENTLOG_INFORMATION_TYPE, L"OIDC Agent iniciado");

        HANDLE handles[2] = { g_hStopEvent, g_hWakeEvent };
        for (;;)
        {
            RunCycle();

            AgentConfig config;
            config.Load();
            DWORD wait = WaitForMultipleObjects(2, handles, FALSE, config.intervalMinutes * 60 * 1000);
            if (wait == WAIT_OBJECT_0)
            {
                break;
            }
            if (wait == WAIT_OBJECT_0 + 1)
            {
                // Let the logon finish (profile load, group membership) before looking at it
                if (WaitForSingleObject(g_hStopEvent, 20000) == WAIT_OBJECT_0)
                {
                    break;
                }
            }
        }

        Log(EVENTLOG_INFORMATION_TYPE, L"OIDC Agent parado");
        CloseHandle(g_hWakeEvent);
        CloseHandle(g_hStopEvent);
        SetState(SERVICE_STOPPED);
    }
}

int wmain(int argc, wchar_t* argv[])
{
    if (argc > 1)
    {
        g_console = true;
        _setmode(_fileno(stdout), _O_U16TEXT);
        _setmode(_fileno(stderr), _O_U16TEXT);
        if (_wcsicmp(argv[1], L"--once") == 0)
        {
            RunCycle();
            PrintStatus();
            return 0;
        }
        if (_wcsicmp(argv[1], L"--status") == 0)
        {
            PrintStatus();
            return 0;
        }
        fwprintf(stderr, L"Uso: OIDCAgent.exe [--once | --status]\n"
                         L"  sem argumentos: executa como serviço do Windows (instalado pelo MSI)\n");
        return 1;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(AGENT_SERVICE_NAME), ServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table))
    {
        if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
        {
            fwprintf(stderr, L"Este programa é um serviço do Windows. Para testar: OIDCAgent.exe --once (prompt elevado)\n");
        }
        return 1;
    }
    return 0;
}
