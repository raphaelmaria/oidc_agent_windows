#include "KeycloakClient.h"
#include "MiniJson.h"

#pragma comment(lib, "winhttp.lib")

namespace
{
    std::string ToUtf8(const std::wstring& w)
    {
        if (w.empty()) return std::string();
        int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
        std::string s(n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
        return s;
    }

    std::wstring FromUtf8(const std::string& s)
    {
        if (s.empty()) return std::wstring();
        int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
        std::wstring w(n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
        return w;
    }

    // RFC 3986 percent-encoding of the UTF-8 bytes (form bodies and query strings)
    std::string UrlEncode(const std::string& s)
    {
        static const char hex[] = "0123456789ABCDEF";
        std::string out;
        for (unsigned char c : s)
        {
            if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')
            {
                out += (char)c;
            }
            else
            {
                out += '%';
                out += hex[c >> 4];
                out += hex[c & 0xF];
            }
        }
        return out;
    }

    std::wstring UrlEncodeW(const std::wstring& w)
    {
        return FromUtf8(UrlEncode(ToUtf8(w)));
    }
}

KeycloakClient::KeycloakClient() = default;

KeycloakClient::~KeycloakClient()
{
    if (m_hConnect) WinHttpCloseHandle(m_hConnect);
    if (m_hSession) WinHttpCloseHandle(m_hSession);
    if (!m_clientSecret.empty()) SecureZeroMemory(&m_clientSecret[0], m_clientSecret.size() * sizeof(wchar_t));
    if (!m_accessToken.empty()) SecureZeroMemory(&m_accessToken[0], m_accessToken.size());
}

bool KeycloakClient::Configure(const std::wstring& authority, const std::wstring& clientId, const std::wstring& clientSecret)
{
    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = ARRAYSIZE(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = ARRAYSIZE(path);
    if (!WinHttpCrackUrl(authority.c_str(), 0, 0, &uc))
    {
        m_lastError = L"Authority is not a valid URL: " + authority;
        return false;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS)
    {
        m_lastError = L"Authority must use HTTPS: " + authority;
        return false;
    }

    std::wstring p = path;
    while (!p.empty() && p.back() == L'/') p.pop_back();
    size_t pos = p.find(L"/realms/");
    if (pos == std::wstring::npos)
    {
        m_lastError = L"Authority must look like https://<host>/realms/<realm>: " + authority;
        return false;
    }
    std::wstring prefix = p.substr(0, pos);           // "" or "/auth" on older Keycloak
    std::wstring realm = p.substr(pos + 8);
    if (realm.empty() || realm.find(L'/') != std::wstring::npos)
    {
        m_lastError = L"Could not read the realm from the authority: " + authority;
        return false;
    }

    m_host = host;
    m_port = uc.nPort;
    m_tokenPath = p + L"/protocol/openid-connect/token";
    m_adminPath = prefix + L"/admin/realms/" + realm;
    m_clientId = clientId;
    m_clientSecret = clientSecret;

    m_hSession = WinHttpOpen(L"OIDCAgent/1.0 (Windows)", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!m_hSession)
    {
        // Pre-8.1 fallback
        m_hSession = WinHttpOpen(L"OIDCAgent/1.0 (Windows)", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!m_hSession)
    {
        m_lastError = L"WinHttpOpen failed";
        return false;
    }
    WinHttpSetTimeouts(m_hSession, 10000, 10000, 30000, 30000);
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
    protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
    if (!WinHttpSetOption(m_hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols)))
    {
        protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        WinHttpSetOption(m_hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
    }

    m_hConnect = WinHttpConnect(m_hSession, m_host.c_str(), m_port, 0);
    if (!m_hConnect)
    {
        m_lastError = L"WinHttpConnect failed";
        return false;
    }
    return true;
}

bool KeycloakClient::Request(const wchar_t* method, const std::wstring& path, const std::string& body,
                             const wchar_t* contentType, bool useBearer, DWORD& status, std::string& response)
{
    status = 0;
    response.clear();
    HINTERNET hRequest = WinHttpOpenRequest(m_hConnect, method, path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hRequest)
    {
        m_lastError = L"WinHttpOpenRequest failed (" + std::to_wstring(GetLastError()) + L")";
        return false;
    }

    std::wstring headers = L"Accept: application/json\r\n";
    if (contentType)
    {
        headers += L"Content-Type: ";
        headers += contentType;
        headers += L"\r\n";
    }
    if (useBearer)
    {
        headers += L"Authorization: Bearer " + FromUtf8(m_accessToken) + L"\r\n";
    }

    BOOL ok = WinHttpSendRequest(hRequest, headers.c_str(), (DWORD)-1L,
                                 body.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(),
                                 (DWORD)body.size(), (DWORD)body.size(), 0);
    SecureZeroMemory(&headers[0], headers.size() * sizeof(wchar_t));
    if (ok)
    {
        ok = WinHttpReceiveResponse(hRequest, nullptr);
    }
    if (!ok)
    {
        m_lastError = L"HTTP request to " + m_host + L" failed (WinHTTP error " + std::to_wstring(GetLastError()) + L")";
        WinHttpCloseHandle(hRequest);
        return false;
    }

    DWORD cb = sizeof(status);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &cb, WINHTTP_NO_HEADER_INDEX);

    const size_t kMaxResponse = 4 * 1024 * 1024;
    for (;;)
    {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
        size_t old = response.size();
        if (old + avail > kMaxResponse) break;
        response.resize(old + avail);
        DWORD read = 0;
        if (!WinHttpReadData(hRequest, &response[old], avail, &read)) { response.resize(old); break; }
        response.resize(old + read);
    }
    WinHttpCloseHandle(hRequest);
    return true;
}

bool KeycloakClient::Authenticate()
{
    if (!m_accessToken.empty() && GetTickCount64() < m_tokenExpiresTick)
    {
        return true;
    }
    if (m_clientId.empty() || m_clientSecret.empty())
    {
        m_lastError = L"Agent client id / secret not configured";
        return false;
    }

    std::string body = "grant_type=client_credentials&client_id=" + UrlEncode(ToUtf8(m_clientId)) +
                       "&client_secret=" + UrlEncode(ToUtf8(m_clientSecret));
    DWORD status;
    std::string response;
    bool ok = Request(L"POST", m_tokenPath, body, L"application/x-www-form-urlencoded", false, status, response);
    SecureZeroMemory(&body[0], body.size());
    if (!ok)
    {
        return false;
    }
    MiniJson::Value json;
    if (status != 200 || !MiniJson::Parse(response, json) || !json.IsObject())
    {
        m_lastError = L"Token request failed with HTTP " + std::to_wstring(status) +
                      L" (check the agent client id/secret and that Service Accounts are enabled on it)";
        return false;
    }
    m_accessToken = json.GetString("access_token");
    const MiniJson::Value* exp = json.Get("expires_in");
    ULONGLONG lifetimeMs = (exp && exp->type == MiniJson::Value::Type::Number) ? (ULONGLONG)(exp->number * 1000) : 60000;
    // Refresh 30 s before expiry
    m_tokenExpiresTick = GetTickCount64() + (lifetimeMs > 30000 ? lifetimeMs - 30000 : lifetimeMs / 2);
    SecureZeroMemory(&response[0], response.size());
    if (m_accessToken.empty())
    {
        m_lastError = L"Token response has no access_token";
        return false;
    }
    return true;
}

LookupResult KeycloakClient::GetUser(const std::wstring& username, KeycloakUser& user)
{
    user = KeycloakUser();
    if (!Authenticate())
    {
        return LookupResult::Error;
    }

    DWORD status;
    std::string response;
    std::wstring path = m_adminPath + L"/users?exact=true&briefRepresentation=true&username=" + UrlEncodeW(username);
    if (!Request(L"GET", path, std::string(), nullptr, true, status, response))
    {
        return LookupResult::Error;
    }
    MiniJson::Value json;
    if (status != 200 || !MiniJson::Parse(response, json) || !json.IsArray())
    {
        m_lastError = L"User lookup failed with HTTP " + std::to_wstring(status) +
                      (status == 403 ? L" (grant the role realm-management/view-users to the agent's service account)" : L"");
        return LookupResult::Error;
    }

    // exact=true already filters, but compare again: usernames are case-insensitive in Keycloak
    const MiniJson::Value* match = nullptr;
    for (const auto& item : json.array)
    {
        if (_wcsicmp(FromUtf8(item.GetString("username")).c_str(), username.c_str()) == 0)
        {
            match = &item;
            break;
        }
    }
    if (!match)
    {
        return LookupResult::NotFound;
    }
    user.id = FromUtf8(match->GetString("id"));
    user.enabled = match->GetBool("enabled", false);
    if (user.id.empty())
    {
        m_lastError = L"User entry has no id";
        return LookupResult::Error;
    }

    path = m_adminPath + L"/users/" + UrlEncodeW(user.id) + L"/groups?briefRepresentation=true&max=1000";
    if (!Request(L"GET", path, std::string(), nullptr, true, status, response))
    {
        return LookupResult::Error;
    }
    if (status != 200 || !MiniJson::Parse(response, json) || !json.IsArray())
    {
        m_lastError = L"Group lookup failed with HTTP " + std::to_wstring(status);
        return LookupResult::Error;
    }
    for (const auto& group : json.array)
    {
        user.groupNames.push_back(FromUtf8(group.GetString("name")));
        user.groupPaths.push_back(FromUtf8(group.GetString("path")));
    }
    return LookupResult::Found;
}
