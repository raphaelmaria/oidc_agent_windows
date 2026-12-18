#pragma once
// Keycloak Admin REST API client used by the OIDC Agent.
//
// Authenticates with the client_credentials grant of a confidential client (default "windows-agent")
// whose service account holds the realm-management role "view-users", then reads:
//   GET {base}/admin/realms/{realm}/users?username={u}&exact=true
//   GET {base}/admin/realms/{realm}/users/{id}/groups?briefRepresentation=true
#include <windows.h>
#include <winhttp.h>
#include <string>
#include <vector>

struct KeycloakUser
{
    std::wstring id;
    bool enabled = false;
    std::vector<std::wstring> groupNames;   // "windows-admin-24h"
    std::vector<std::wstring> groupPaths;   // "/windows-admin-24h" or "/parent/windows-admin-24h"
};

enum class LookupResult
{
    Found,
    NotFound,   // Keycloak answered and the user does not exist
    Error       // network / auth / server error: callers must not act on it
};

class KeycloakClient
{
public:
    KeycloakClient();
    ~KeycloakClient();

    // authority: https://host[/prefix]/realms/<realm>
    bool Configure(const std::wstring& authority, const std::wstring& clientId, const std::wstring& clientSecret);
    bool Authenticate();
    LookupResult GetUser(const std::wstring& username, KeycloakUser& user);

    const std::wstring& LastError() const { return m_lastError; }

private:
    bool Request(const wchar_t* method, const std::wstring& path, const std::string& body,
                 const wchar_t* contentType, bool useBearer, DWORD& status, std::string& response);

    HINTERNET m_hSession = nullptr;
    HINTERNET m_hConnect = nullptr;
    std::wstring m_host;
    INTERNET_PORT m_port = INTERNET_DEFAULT_HTTPS_PORT;
    std::wstring m_tokenPath;   // {prefix}/realms/{realm}/protocol/openid-connect/token
    std::wstring m_adminPath;   // {prefix}/admin/realms/{realm}
    std::wstring m_clientId;
    std::wstring m_clientSecret;
    std::string m_accessToken;
    ULONGLONG m_tokenExpiresTick = 0;
    std::wstring m_lastError;
};
