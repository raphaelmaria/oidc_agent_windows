#include "pch.h"
#include "OIDCAuthentication.h"
#include "EnterpriseCompliance.h"
#include <strsafe.h>
#include <sddl.h>
#include <dpapi.h>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "crypt32.lib")

COIDCAuthentication::COIDCAuthentication() :
    m_hSession(nullptr),
    m_bInitialized(FALSE),
    m_dwFailedAuthAttempts(0)
{
    InitializeCriticalSection(&m_csAuth);
    GetSystemTimeAsFileTime(&m_ftLastAuthAttempt);
}

COIDCAuthentication::~COIDCAuthentication()
{
    if (m_hSession)
    {
        WinHttpCloseHandle(m_hSession);
    }
    
    DeleteCriticalSection(&m_csAuth);
}

HRESULT COIDCAuthentication::Initialize(PCWSTR pszAuthority, PCWSTR pszClientId, PCWSTR pszClientSecret, PCWSTR pszTenantId)
{
    HRESULT hr = S_OK;
    
    if (!pszAuthority || !pszClientId)
    {
        return E_INVALIDARG;
    }
    
    EnterCriticalSection(&m_csAuth);
    
    try
    {
        m_wstrTenantId = pszTenantId ? pszTenantId : L"";
        m_wstrClientId = pszClientId;
        
        // Encrypt and store client secret if provided
        if (pszClientSecret && *pszClientSecret)
        {
            hr = _EncryptClientSecret(pszClientSecret, m_wstrClientSecret);
        }
        else
        {
            m_wstrClientSecret = L"";
        }
        
        if (SUCCEEDED(hr))
        {
            // Build authority URL - allow full OIDC/Keycloak authority URL
            m_wstrAuthorityUrl = pszAuthority;
            
            // If authority looks like Azure AD and tenant was passed, append it
            if (m_wstrAuthorityUrl.find(L"login.microsoftonline.com") != std::wstring::npos && !m_wstrTenantId.empty())
            {
                if (m_wstrAuthorityUrl.back() != L'/') m_wstrAuthorityUrl += L'/';
                m_wstrAuthorityUrl += m_wstrTenantId;
            }
            
            m_wstrGraphUrl = AZURE_AD_GRAPH_URL;
            
            // Initialize WinHTTP session with TLS 1.2/1.3
            m_hSession = WinHttpOpen(L"OIDCCredentialProvider/1.1",
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0);
            
            if (m_hSession)
            {
                // Enforce modern secure protocols (TLS 1.2 / TLS 1.3)
                DWORD dwProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
                dwProtocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
                WinHttpSetOption(m_hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &dwProtocols, sizeof(dwProtocols));

                // Bounded timeouts: device-flow polling runs while the sign-in screen waits on it
                WinHttpSetTimeouts(m_hSession, 10000, 10000, 15000, 15000);

                m_bInitialized = TRUE;
                _LogAuthenticationEvent(L"OIDCInitialized", L"OIDC authentication module initialized", NIST_EVENT_INFO);
            }
            else
            {
                hr = HRESULT_FROM_WIN32(GetLastError());
                _LogAuthenticationEvent(L"OIDCInitFailed", L"Failed to initialize WinHTTP session", NIST_EVENT_ERROR);
            }
        }
    }
    catch (...)
    {
        hr = E_FAIL;
    }
    
    LeaveCriticalSection(&m_csAuth);
    return hr;
}

// ---------------------------------------------------------------------------
// OAuth 2.0 Device Authorization Grant (RFC 8628) against Keycloak
//   1. POST {realm}/protocol/openid-connect/auth/device  -> device_code + user_code
//   2. User opens verification_uri on another device and signs in (MFA included)
//   3. POST {realm}/protocol/openid-connect/token with the device_code grant until tokens are issued
// The user's Keycloak password never touches this machine.
// ---------------------------------------------------------------------------

std::wstring COIDCAuthentication::_BuildKeycloakEndpoint(PCWSTR pszPath) const
{
    std::wstring url = m_wstrAuthorityUrl;

    // Accept an authority configured with a trailing endpoint (e.g. .../protocol/openid-connect/token)
    size_t protoPos = url.find(L"/protocol/openid-connect");
    if (protoPos != std::wstring::npos)
    {
        url.erase(protoPos);
    }
    while (!url.empty() && url.back() == L'/')
    {
        url.pop_back();
    }

    url += L"/protocol/openid-connect/";
    url += pszPath;
    return url;
}

std::wstring COIDCAuthentication::_UrlEncode(const std::wstring& value)
{
    std::string utf8;
    int cb = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.length(), nullptr, 0, nullptr, nullptr);
    if (cb > 0)
    {
        utf8.resize(cb);
        WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.length(), &utf8[0], cb, nullptr, nullptr);
    }

    static const wchar_t hex[] = L"0123456789ABCDEF";
    std::wstring encoded;
    for (unsigned char ch : utf8)
    {
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.' || ch == '~')
        {
            encoded += (wchar_t)ch;
        }
        else
        {
            encoded += L'%';
            encoded += hex[ch >> 4];
            encoded += hex[ch & 0x0F];
        }
    }
    return encoded;
}

void COIDCAuthentication::SetScopes(const std::vector<std::wstring>& scopes)
{
    std::wstring joined = L"openid";
    for (const auto& scope : scopes)
    {
        if (scope.empty() || _wcsicmp(scope.c_str(), L"openid") == 0)
        {
            continue;
        }
        joined += L" ";
        joined += scope;
    }
    m_wstrScopes = joined;
}

void COIDCAuthentication::_AppendClientCredentials(std::wstring& body)
{
    body += L"client_id=" + _UrlEncode(m_wstrClientId);

    // Confidential clients only; the recommended Keycloak setup is a public client
    std::wstring secret;
    if (!m_wstrClientSecret.empty() && SUCCEEDED(_DecryptClientSecret(m_wstrClientSecret.c_str(), secret)) && !secret.empty())
    {
        body += L"&client_secret=" + _UrlEncode(secret);
        SecureZeroMemory(const_cast<WCHAR*>(secret.data()), secret.length() * sizeof(WCHAR));
    }
}

HRESULT COIDCAuthentication::StartDeviceAuthorization(DeviceAuthorization& deviceAuth)
{
    deviceAuth = DeviceAuthorization();
    m_wstrLastError.clear();
    m_wstrLastErrorDescription.clear();

    if (!m_bInitialized)
    {
        return E_UNEXPECTED;
    }

    EnterCriticalSection(&m_csAuth);
    HRESULT hr = S_OK;

    try
    {
        std::wstring url = _BuildKeycloakEndpoint(L"auth/device");

        std::wstring body;
        _AppendClientCredentials(body);
        body += L"&scope=" + _UrlEncode(m_wstrScopes.empty() ? std::wstring(L"openid profile email") : m_wstrScopes);

        PWSTR pwszResponse = nullptr;
        hr = _MakeHTTPRequest(url.c_str(), L"POST", L"Content-Type: application/x-www-form-urlencoded\r\n", body.c_str(), &pwszResponse);

        if (SUCCEEDED(hr) && pwszResponse)
        {
            _ParseJSONResponse(pwszResponse, L"device_code", deviceAuth.deviceCode);
            _ParseJSONResponse(pwszResponse, L"user_code", deviceAuth.userCode);
            _ParseJSONResponse(pwszResponse, L"verification_uri", deviceAuth.verificationUri);
            _ParseJSONResponse(pwszResponse, L"verification_uri_complete", deviceAuth.verificationUriComplete);
            _ParseJSONNumber(pwszResponse, L"expires_in", deviceAuth.expiresIn);
            _ParseJSONNumber(pwszResponse, L"interval", deviceAuth.interval);

            if (deviceAuth.interval == 0) deviceAuth.interval = 5;
            if (deviceAuth.expiresIn == 0) deviceAuth.expiresIn = 600;

            if (deviceAuth.deviceCode.empty() || deviceAuth.userCode.empty() || deviceAuth.verificationUri.empty())
            {
                // Keycloak answered, but refused: surface the OAuth error so the tile does not blame the network
                _ParseJSONResponse(pwszResponse, L"error", m_wstrLastError);
                _ParseJSONResponse(pwszResponse, L"error_description", m_wstrLastErrorDescription);

                if (m_wstrLastError == L"invalid_client")
                {
                    hr = E_ACCESSDENIED;                                   // client disabled, unknown, or wrong secret
                }
                else if (m_wstrLastError == L"unauthorized_client" || m_wstrLastError == L"unsupported_grant_type" || m_wstrLastError == L"invalid_grant")
                {
                    hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);          // Device Authorization Grant not enabled
                }
                else if (m_wstrLastError == L"invalid_scope")
                {
                    hr = HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER);
                }
                else
                {
                    hr = E_FAIL;
                }

                std::wstring details = L"Keycloak refused the device authorization request: ";
                details += m_wstrLastError.empty() ? L"no device_code in response (is the Device Authorization Grant enabled on the client?)" : m_wstrLastError;
                if (!m_wstrLastErrorDescription.empty()) details += L" - " + m_wstrLastErrorDescription;
                _LogAuthenticationEvent(L"DeviceAuthorizationFailed", details.c_str(), NIST_EVENT_ERROR);
            }
            else
            {
                _LogAuthenticationEvent(L"DeviceAuthorizationStarted", L"Device authorization request created in Keycloak", NIST_EVENT_INFO);
            }
            CoTaskMemFree(pwszResponse);
        }
        else
        {
            // Network / TLS failure: keep the WinHTTP error (e.g. 12007 name not resolved, 12029 cannot connect,
            // 12175 secure failure) so the event log tells which one it was
            if (SUCCEEDED(hr)) hr = E_FAIL;
            WCHAR szDetails[256];
            swprintf_s(szDetails, L"Could not reach Keycloak device authorization endpoint (HRESULT=0x%08X) at %s", hr, url.c_str());
            _LogAuthenticationEvent(L"KeycloakConnectFailed", szDetails, NIST_EVENT_ERROR);
        }
    }
    catch (...)
    {
        hr = E_FAIL;
    }

    LeaveCriticalSection(&m_csAuth);
    return hr;
}

HRESULT COIDCAuthentication::AuthenticateWithPassword(PCWSTR pszUsername, PCWSTR pszPassword, PCWSTR pszOtp, std::wstring& accessToken)
{
    accessToken.clear();
    m_wstrLastError.clear();
    m_wstrLastErrorDescription.clear();
    m_bLastNetworkFailure = false;

    if (!m_bInitialized)
    {
        return E_UNEXPECTED;
    }
    if (!pszUsername || !*pszUsername || !pszPassword || !*pszPassword)
    {
        return E_INVALIDARG;
    }

    EnterCriticalSection(&m_csAuth);
    HRESULT hr = S_OK;
    std::wstring body;

    try
    {
        std::wstring url = _BuildKeycloakEndpoint(L"token");

        body = L"grant_type=password&username=" + _UrlEncode(pszUsername);
        body += L"&password=" + _UrlEncode(pszPassword);
        if (pszOtp && *pszOtp)
        {
            // Keycloak's direct grant OTP step reads "otp" (current) or "totp" (older releases)
            std::wstring otp = _UrlEncode(pszOtp);
            body += L"&otp=" + otp + L"&totp=" + otp;
        }
        body += L"&scope=" + _UrlEncode(m_wstrScopes.empty() ? std::wstring(L"openid profile email") : m_wstrScopes);
        body += L"&";
        _AppendClientCredentials(body);

        PWSTR pwszResponse = nullptr;
        hr = _MakeHTTPRequest(url.c_str(), L"POST", L"Content-Type: application/x-www-form-urlencoded\r\n", body.c_str(), &pwszResponse);

        if (SUCCEEDED(hr) && pwszResponse)
        {
            if (SUCCEEDED(_ParseJSONResponse(pwszResponse, L"access_token", accessToken)) && !accessToken.empty())
            {
                hr = S_OK;
                _LogAuthenticationEvent(L"KeycloakAuthSuccess", L"User authenticated with Keycloak (password grant)", NIST_EVENT_AUDIT);
            }
            else
            {
                _ParseJSONResponse(pwszResponse, L"error", m_wstrLastError);
                _ParseJSONResponse(pwszResponse, L"error_description", m_wstrLastErrorDescription);

                if (m_wstrLastError == L"invalid_grant")
                {
                    hr = HRESULT_FROM_WIN32(ERROR_LOGON_FAILURE);
                }
                else if (m_wstrLastError == L"invalid_client")
                {
                    hr = E_ACCESSDENIED;
                }
                else if (m_wstrLastError == L"unauthorized_client" || m_wstrLastError == L"unsupported_grant_type")
                {
                    hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
                }
                else
                {
                    hr = E_FAIL;
                }

                // Never log the password: only Keycloak's error code and description
                std::wstring details = L"Keycloak refused the password grant: " + m_wstrLastError;
                if (!m_wstrLastErrorDescription.empty()) details += L" - " + m_wstrLastErrorDescription;
                _LogAuthenticationEvent(L"KeycloakAuthFailed", details.c_str(), NIST_EVENT_WARNING);
            }
            CoTaskMemFree(pwszResponse);
        }
        else
        {
            if (SUCCEEDED(hr)) hr = E_FAIL;
            m_bLastNetworkFailure = true;
            WCHAR szDetails[256];
            swprintf_s(szDetails, L"Could not reach Keycloak token endpoint (HRESULT=0x%08X)", hr);
            _LogAuthenticationEvent(L"KeycloakConnectFailed", szDetails, NIST_EVENT_WARNING);
        }
    }
    catch (...)
    {
        hr = E_FAIL;
    }

    if (!body.empty())
    {
        SecureZeroMemory(&body[0], body.length() * sizeof(WCHAR));
    }
    LeaveCriticalSection(&m_csAuth);
    return hr;
}

DevicePollResult COIDCAuthentication::PollDeviceToken(PCWSTR pszDeviceCode, std::wstring& accessToken, std::wstring& errorDescription)
{
    accessToken.clear();
    errorDescription.clear();

    if (!pszDeviceCode || !*pszDeviceCode || !m_bInitialized)
    {
        return DevicePollResult::Error;
    }

    EnterCriticalSection(&m_csAuth);
    DevicePollResult result = DevicePollResult::Error;

    try
    {
        std::wstring url = _BuildKeycloakEndpoint(L"token");

        std::wstring body = L"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=";
        body += _UrlEncode(pszDeviceCode);
        body += L"&";
        _AppendClientCredentials(body);

        PWSTR pwszResponse = nullptr;
        HRESULT hr = _MakeHTTPRequest(url.c_str(), L"POST", L"Content-Type: application/x-www-form-urlencoded\r\n", body.c_str(), &pwszResponse);

        if (SUCCEEDED(hr) && pwszResponse)
        {
            if (SUCCEEDED(_ParseJSONResponse(pwszResponse, L"access_token", accessToken)) && !accessToken.empty())
            {
                result = DevicePollResult::Success;
                _LogAuthenticationEvent(L"KeycloakAuthSuccess", L"User authenticated with Keycloak (device authorization grant)", NIST_EVENT_AUDIT);
            }
            else
            {
                std::wstring error;
                _ParseJSONResponse(pwszResponse, L"error", error);
                _ParseJSONResponse(pwszResponse, L"error_description", errorDescription);

                if (error == L"authorization_pending")      result = DevicePollResult::Pending;
                else if (error == L"slow_down")             result = DevicePollResult::SlowDown;
                else if (error == L"access_denied")         result = DevicePollResult::Denied;
                else if (error == L"expired_token")         result = DevicePollResult::Expired;
                else                                        result = DevicePollResult::Error;

                if (result == DevicePollResult::Denied || result == DevicePollResult::Expired || result == DevicePollResult::Error)
                {
                    std::wstring details = L"Device token request failed: " + error;
                    if (!errorDescription.empty()) details += L" - " + errorDescription;
                    _LogAuthenticationEvent(L"KeycloakAuthFailed", details.c_str(), NIST_EVENT_WARNING);
                }
            }
            CoTaskMemFree(pwszResponse);
        }
        else
        {
            // Transient network failure: keep polling until the device code expires
            result = DevicePollResult::Pending;
            _LogAuthenticationEvent(L"KeycloakConnectFailed", L"Could not reach Keycloak token endpoint while polling", NIST_EVENT_WARNING);
        }
    }
    catch (...)
    {
        result = DevicePollResult::Error;
    }

    LeaveCriticalSection(&m_csAuth);
    return result;
}

HRESULT COIDCAuthentication::GetKeycloakUserInfo(PCWSTR pszAccessToken, std::wstring& preferredUsername, std::wstring& email, std::wstring& displayName)
{
    preferredUsername.clear();
    email.clear();
    displayName.clear();

    if (!pszAccessToken || !*pszAccessToken || !m_bInitialized)
    {
        return E_INVALIDARG;
    }

    std::wstring url = _BuildKeycloakEndpoint(L"userinfo");
    std::wstring authHeader = L"Authorization: Bearer ";
    authHeader += pszAccessToken;
    authHeader += L"\r\n";

    PWSTR pwszUserinfo = nullptr;
    HRESULT hr = _MakeHTTPRequest(url.c_str(), L"GET", authHeader.c_str(), nullptr, &pwszUserinfo);
    if (SUCCEEDED(hr) && pwszUserinfo)
    {
        _ParseJSONResponse(pwszUserinfo, L"preferred_username", preferredUsername);
        _ParseJSONResponse(pwszUserinfo, L"email", email);
        _ParseJSONResponse(pwszUserinfo, L"name", displayName);
        CoTaskMemFree(pwszUserinfo);
    }
    else if (SUCCEEDED(hr))
    {
        hr = E_FAIL;
    }

    return (SUCCEEDED(hr) && !preferredUsername.empty()) ? S_OK : E_FAIL;
}

HRESULT COIDCAuthentication::ParseGroupsFromJwt(PCWSTR pszToken, std::vector<std::wstring>& groups)
{
    groups.clear();
    if (!pszToken) return E_INVALIDARG;

    std::wstring token = pszToken;
    size_t firstDot = token.find(L'.');
    size_t secondDot = token.find(L'.', firstDot + 1);
    if (firstDot == std::wstring::npos || secondDot == std::wstring::npos)
    {
        return E_INVALIDARG;
    }

    std::wstring payloadB64 = token.substr(firstDot + 1, secondDot - firstDot - 1);
    // Base64URL to standard Base64
    for (auto& ch : payloadB64)
    {
        if (ch == L'-') ch = L'+';
        else if (ch == L'_') ch = L'/';
    }
    while (payloadB64.length() % 4 != 0)
    {
        payloadB64 += L'=';
    }

    DWORD cbBinary = 0;
    if (CryptStringToBinaryW(payloadB64.c_str(), (DWORD)payloadB64.length(), CRYPT_STRING_BASE64, nullptr, &cbBinary, nullptr, nullptr))
    {
        std::vector<BYTE> binary(cbBinary + 1, 0);
        if (CryptStringToBinaryW(payloadB64.c_str(), (DWORD)payloadB64.length(), CRYPT_STRING_BASE64, binary.data(), &cbBinary, nullptr, nullptr))
        {
            binary[cbBinary] = 0;
            std::string jsonStr(reinterpret_cast<char*>(binary.data()));

            // Find "groups":[...] or "roles":[...]
            auto parseArray = [&](const std::string& key) {
                size_t pos = jsonStr.find("\"" + key + "\":");
                if (pos != std::string::npos)
                {
                    size_t openBracket = jsonStr.find('[', pos);
                    size_t closeBracket = jsonStr.find(']', openBracket);
                    if (openBracket != std::string::npos && closeBracket != std::string::npos)
                    {
                        std::string arrayContent = jsonStr.substr(openBracket + 1, closeBracket - openBracket - 1);
                        size_t itemStart = 0;
                        while ((itemStart = arrayContent.find('"', itemStart)) != std::string::npos)
                        {
                            size_t itemEnd = arrayContent.find('"', itemStart + 1);
                            if (itemEnd == std::string::npos) break;
                            std::string item = arrayContent.substr(itemStart + 1, itemEnd - itemStart - 1);
                            
                            int wlen = MultiByteToWideChar(CP_UTF8, 0, item.c_str(), -1, nullptr, 0);
                            if (wlen > 1)
                            {
                                std::wstring witem(wlen - 1, 0);
                                MultiByteToWideChar(CP_UTF8, 0, item.c_str(), -1, &witem[0], wlen);
                                groups.push_back(witem);
                            }
                            itemStart = itemEnd + 1;
                        }
                    }
                }
            };

            parseArray("groups");
            parseArray("roles");
            return S_OK;
        }
    }
    return E_FAIL;
}

HRESULT COIDCAuthentication::AuthenticateUser(PCWSTR pszUsername, PCWSTR pszPassword, BOOL* pbMFACompleted)
{
    HRESULT hr = S_OK;
    
    if (!pszUsername || !pszPassword || !pbMFACompleted || !m_bInitialized)
    {
        return E_INVALIDARG;
    }
    
    *pbMFACompleted = FALSE;
    
    EnterCriticalSection(&m_csAuth);
    
    try
    {
        // Build token request
        std::wstring wstrUrl = m_wstrAuthorityUrl + AZURE_AD_TOKEN_ENDPOINT;
        
        // Prepare request data
        std::wstring wstrData = L"grant_type=password&scope=";
        wstrData += AZURE_AD_SCOPE_USERREAD;
        wstrData += L"&username=";
        wstrData += pszUsername;
        wstrData += L"&password=";
        wstrData += pszPassword;
        wstrData += L"&client_id=";
        wstrData += m_wstrClientId;
        
        // Decrypt client secret
        std::wstring wstrClientSecret;
        hr = _DecryptClientSecret(m_wstrClientSecret.c_str(), wstrClientSecret);
        
        if (SUCCEEDED(hr))
        {
            wstrData += L"&client_secret=";
            wstrData += wstrClientSecret;
            
            // Secure clear the decrypted secret
            SecureZeroMemory(const_cast<WCHAR*>(wstrClientSecret.data()), 
                wstrClientSecret.length() * sizeof(WCHAR));
        }
        
        if (SUCCEEDED(hr))
        {
            // Prepare headers
            std::wstring wstrHeaders = L"Content-Type: application/x-www-form-urlencoded\r\n";
            
            // Make authentication request
            PWSTR pwszResponse = nullptr;
            hr = _MakeHTTPRequest(wstrUrl.c_str(), L"POST", wstrHeaders.c_str(), wstrData.c_str(), &pwszResponse);
            
            if (SUCCEEDED(hr) && pwszResponse)
            {
                // Parse response
                std::wstring wstrAccessToken;
                hr = _ParseJSONResponse(pwszResponse, L"access_token", wstrAccessToken);
                
                if (SUCCEEDED(hr))
                {
                    // Check if MFA is required
                    std::wstring wstrError;
                    HRESULT hrError = _ParseJSONResponse(pwszResponse, L"error", wstrError);
                    
                    if (SUCCEEDED(hrError) && wstrError == L"mfa_required")
                    {
                        // Initiate MFA flow
                        hr = InitiateMFA(pszUsername, wstrAccessToken.c_str());
                        if (SUCCEEDED(hr))
                        {
                            *pbMFACompleted = FALSE; // MFA initiated but not completed
                            _LogAuthenticationEvent(L"MFARequired", L"MFA required for user authentication", NIST_EVENT_INFO);
                        }
                    }
                    else
                    {
                        // Authentication successful, validate token
                        BOOL bValid = FALSE;
                        hr = _ValidateJWT(wstrAccessToken.c_str(), &bValid);
                        
                        if (SUCCEEDED(hr) && bValid)
                        {
                            *pbMFACompleted = TRUE;
                            _LogAuthenticationEvent(L"AuthenticationSuccess", L"User authenticated successfully", NIST_EVENT_AUDIT);
                            
                            // Reset failed attempts counter
                            m_dwFailedAuthAttempts = 0;
                        }
                        else
                        {
                            hr = E_FAIL;
                            _LogAuthenticationEvent(L"TokenValidationFailed", L"Access token validation failed", NIST_EVENT_ERROR);
                        }
                    }
                }
                else
                {
                    // Parse error response
                    PWSTR pwszErrorMessage = nullptr;
                    _ParseAzureADError(pwszResponse, &pwszErrorMessage);
                    
                    m_dwFailedAuthAttempts++;
                    GetSystemTimeAsFileTime(&m_ftLastAuthAttempt);
                    
                    _LogAuthenticationEvent(L"AuthenticationFailed", 
                        pwszErrorMessage ? pwszErrorMessage : L"Authentication failed", 
                        NIST_EVENT_WARNING);
                    
                    if (pwszErrorMessage)
                    {
                        CoTaskMemFree(pwszErrorMessage);
                    }
                    
                    hr = E_ACCESSDENIED;
                }
                
                CoTaskMemFree(pwszResponse);
            }
            else
            {
                m_dwFailedAuthAttempts++;
                _LogAuthenticationEvent(L"HTTPRequestFailed", L"HTTP authentication request failed", NIST_EVENT_ERROR);
            }
        }
    }
    catch (...)
    {
        hr = E_FAIL;
        _LogAuthenticationEvent(L"AuthenticationException", L"Exception during authentication", NIST_EVENT_ERROR);
    }
    
    LeaveCriticalSection(&m_csAuth);
    return hr;
}

HRESULT COIDCAuthentication::InitiateMFA(PCWSTR pszUsername, PCWSTR pszAccessToken)
{
    HRESULT hr = S_OK;
    
    if (!pszUsername || !pszAccessToken || !m_bInitialized)
    {
        return E_INVALIDARG;
    }
    
    // Get available MFA methods
    std::vector<std::wstring> mfaMethods;
    hr = GetMFAMethods(pszAccessToken, mfaMethods);
    
    if (SUCCEEDED(hr) && !mfaMethods.empty())
    {
        // For NIST 800-171 compliance, we prefer authenticator app or SMS
        BOOL bHasAuthenticator = FALSE, bHasSMS = FALSE, bHasPhone = FALSE;
        
        for (const auto& method : mfaMethods)
        {
            if (method.find(L"microsoftAuthenticator") != std::wstring::npos)
                bHasAuthenticator = TRUE;
            else if (method.find(L"sms") != std::wstring::npos)
                bHasSMS = TRUE;
            else if (method.find(L"voice") != std::wstring::npos)
                bHasPhone = TRUE;
        }
        
        // Select the most secure method available
        std::wstring selectedMethod;
        if (bHasAuthenticator)
            selectedMethod = L"microsoftAuthenticator";
        else if (bHasSMS)
            selectedMethod = L"sms";
        else if (bHasPhone)
            selectedMethod = L"voice";
        
        if (!selectedMethod.empty())
        {
            // Build MFA challenge request
            std::wstring wstrUrl = m_wstrGraphUrl + L"/v1.0/me/authentication/";
            wstrUrl += selectedMethod;
            wstrUrl += L"/challenge";
            
            std::wstring wstrHeaders;
            hr = _BuildHeaders(pszAccessToken, wstrHeaders);
            
            if (SUCCEEDED(hr))
            {
                PWSTR pwszResponse = nullptr;
                hr = _MakeHTTPRequest(wstrUrl.c_str(), L"POST", wstrHeaders.c_str(), nullptr, &pwszResponse);
                
                if (SUCCEEDED(hr))
                {
                    _LogAuthenticationEvent(L"MFAChallengeInitiated", L"MFA challenge sent to user", NIST_EVENT_INFO);
                    CoTaskMemFree(pwszResponse);
                }
                else
                {
                    _LogAuthenticationEvent(L"MFAChallengeFailed", L"Failed to initiate MFA challenge", NIST_EVENT_ERROR);
                }
            }
        }
        else
        {
            hr = E_FAIL;
            _LogAuthenticationEvent(L"NoMFAMethods", L"No suitable MFA methods available", NIST_EVENT_ERROR);
        }
    }
    
    return hr;
}

HRESULT COIDCAuthentication::GetUserSid(PCWSTR pszUsername, std::wstring* pwstrUserSid)
{
    HRESULT hr = S_OK;
    
    if (!pszUsername || !pwstrUserSid)
    {
        return E_INVALIDARG;
    }
    
    // For Azure AD users, we need to get the object ID and convert it to a SID format
    // This is a simplified implementation - in production you'd query Azure AD Graph API
    
    // Generate a consistent SID based on the username
    // Azure AD users typically have SIDs in the format: S-1-12-1-{hash}
    DWORD dwHash = 0;
    for (const WCHAR* pwch = pszUsername; *pwch; pwch++)
    {
        dwHash = dwHash * 31 + *pwch;
    }
    
    WCHAR szSid[256];
    StringCchPrintf(szSid, ARRAYSIZE(szSid), L"S-1-12-1-%lu", dwHash);
    
    *pwstrUserSid = szSid;
    
    return hr;
}

HRESULT COIDCAuthentication::RegisterDevice(PCWSTR pszDeviceName, PCWSTR pszPublicKey, PWSTR* ppszDeviceId)
{
    HRESULT hr = S_OK;
    
    if (!pszDeviceName || !pszPublicKey || !ppszDeviceId || !m_bInitialized)
    {
        return E_INVALIDARG;
    }
    
    // Build device registration JSON
    std::wstring wstrJsonData = L"{";
    wstrJsonData += L"\"displayName\":\"" + std::wstring(pszDeviceName) + L"\",";
    wstrJsonData += L"\"deviceType\":\"WindowsWorkstation\",";
    wstrJsonData += L"\"operatingSystem\":\"Windows\",";
    wstrJsonData += L"\"publicKey\":\"" + std::wstring(pszPublicKey) + L"\",";
    wstrJsonData += L"\"trustType\":\"Azure AD registered\"";
    wstrJsonData += L"}";
    
    std::wstring wstrUrl = m_wstrGraphUrl + AZURE_AD_DEVICE_ENDPOINT;
    std::wstring wstrHeaders = L"Content-Type: application/json\r\n";
    wstrHeaders += L"Authorization: Bearer " + m_wstrClientSecret + L"\r\n"; // This would be the access token
    
    PWSTR pwszResponse = nullptr;
    hr = _MakeHTTPRequest(wstrUrl.c_str(), L"POST", wstrHeaders.c_str(), wstrJsonData.c_str(), &pwszResponse);
    
    if (SUCCEEDED(hr) && pwszResponse)
    {
        std::wstring wstrDeviceId;
        hr = _ParseJSONResponse(pwszResponse, L"id", wstrDeviceId);
        
        if (SUCCEEDED(hr))
        {
            hr = SHStrDup(wstrDeviceId.c_str(), ppszDeviceId);
            _LogAuthenticationEvent(L"DeviceRegistered", L"Device registered with Azure AD", NIST_EVENT_AUDIT);
        }
        
        CoTaskMemFree(pwszResponse);
    }
    
    return hr;
}

// Private helper methods
HRESULT COIDCAuthentication::_MakeHTTPRequest(PCWSTR pszUrl, PCWSTR pszMethod, PCWSTR pszHeaders, PCWSTR pszData, PWSTR* ppszResponse)
{
    HRESULT hr = S_OK;
    HINTERNET hConnect = nullptr, hRequest = nullptr;
    
    if (!pszUrl || !pszMethod || !ppszResponse)
    {
        return E_INVALIDARG;
    }
    
    *ppszResponse = nullptr;
    
    try
    {
        // Parse URL
        URL_COMPONENTS urlComp = {};
        urlComp.dwStructSize = sizeof(urlComp);
        urlComp.dwSchemeLength = (DWORD)-1;
        urlComp.dwHostNameLength = (DWORD)-1;
        urlComp.dwUrlPathLength = (DWORD)-1;
        urlComp.dwExtraInfoLength = (DWORD)-1;
        
        if (!WinHttpCrackUrl(pszUrl, (DWORD)wcslen(pszUrl), 0, &urlComp))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        
        // Extract host name
        std::wstring wstrHostName(urlComp.lpszHostName, urlComp.dwHostNameLength);
        std::wstring wstrUrlPath(urlComp.lpszUrlPath, urlComp.dwUrlPathLength);
        
        // Connect to server
        hConnect = WinHttpConnect(m_hSession, wstrHostName.c_str(), urlComp.nPort, 0);
        if (!hConnect)
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            goto Cleanup;
        }
        
        // Create request
        DWORD dwFlags = (urlComp.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        hRequest = WinHttpOpenRequest(hConnect, pszMethod, wstrUrlPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, dwFlags);
        if (!hRequest)
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            goto Cleanup;
        }
        
        // Add headers
        if (pszHeaders)
        {
            WinHttpAddRequestHeaders(hRequest, pszHeaders, (DWORD)wcslen(pszHeaders), WINHTTP_ADDREQ_FLAG_ADD);
        }
        
        // Convert request body to UTF-8 for standards-compliant HTTP transmission
        std::string utf8Data;
        if (pszData && *pszData)
        {
            int cbUtf8 = WideCharToMultiByte(CP_UTF8, 0, pszData, -1, nullptr, 0, nullptr, nullptr);
            if (cbUtf8 > 1)
            {
                utf8Data.resize(cbUtf8 - 1);
                WideCharToMultiByte(CP_UTF8, 0, pszData, -1, &utf8Data[0], cbUtf8, nullptr, nullptr);
            }
        }

        // Send request with UTF-8 payload
        DWORD dwDataLength = static_cast<DWORD>(utf8Data.length());
        LPVOID pPostData = (dwDataLength > 0) ? const_cast<char*>(utf8Data.data()) : WINHTTP_NO_REQUEST_DATA;
        BOOL bSent = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, pPostData, dwDataLength, dwDataLength, 0);
        DWORD dwSendError = bSent ? ERROR_SUCCESS : GetLastError();
        // The body can carry the user's password (password grant) or the client secret
        if (!utf8Data.empty())
        {
            SecureZeroMemory(&utf8Data[0], utf8Data.size());
        }
        if (!bSent)
        {
            hr = HRESULT_FROM_WIN32(dwSendError);
            goto Cleanup;
        }
        
        // Receive response
        if (!WinHttpReceiveResponse(hRequest, nullptr))
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            goto Cleanup;
        }
        
        // Get response data
        DWORD dwSize = 0;
        DWORD dwDownloaded = 0;
        std::string strResponse;
        
        do
        {
            dwSize = 0;
            WinHttpQueryDataAvailable(hRequest, &dwSize);
            
            if (dwSize > 0)
            {
                char* pszBuffer = new char[dwSize + 1];
                ZeroMemory(pszBuffer, dwSize + 1);
                
                if (WinHttpReadData(hRequest, pszBuffer, dwSize, &dwDownloaded))
                {
                    strResponse += pszBuffer;
                }
                
                delete[] pszBuffer;
            }
        } while (dwSize > 0);
        
        // Convert to wide string
        if (!strResponse.empty())
        {
            int cchWide = MultiByteToWideChar(CP_UTF8, 0, strResponse.c_str(), -1, nullptr, 0);
            if (cchWide > 0)
            {
                *ppszResponse = (PWSTR)CoTaskMemAlloc(cchWide * sizeof(WCHAR));
                if (*ppszResponse)
                {
                    MultiByteToWideChar(CP_UTF8, 0, strResponse.c_str(), -1, *ppszResponse, cchWide);
                }
                else
                {
                    hr = E_OUTOFMEMORY;
                }
            }
        }
    }
    catch (...)
    {
        hr = E_FAIL;
    }
    
Cleanup:
    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    
    return hr;
}

HRESULT COIDCAuthentication::_ParseJSONResponse(PCWSTR pszJson, PCWSTR pszKey, std::wstring& value)
{
    // Simplified JSON parsing - in production, use a proper JSON library
    if (!pszJson || !pszKey)
    {
        return E_INVALIDARG;
    }
    
    std::wstring wstrJson = pszJson;
    std::wstring wstrKey = L"\"";
    wstrKey += pszKey;
    wstrKey += L"\":\"";
    
    size_t pos = wstrJson.find(wstrKey);
    if (pos != std::wstring::npos)
    {
        pos += wstrKey.length();
        size_t endPos = wstrJson.find(L"\"", pos);
        if (endPos != std::wstring::npos)
        {
            value = wstrJson.substr(pos, endPos - pos);
            return S_OK;
        }
    }
    
    return E_FAIL;
}

HRESULT COIDCAuthentication::_ParseJSONNumber(PCWSTR pszJson, PCWSTR pszKey, DWORD& value)
{
    if (!pszJson || !pszKey)
    {
        return E_INVALIDARG;
    }

    std::wstring wstrJson = pszJson;
    std::wstring wstrKey = L"\"";
    wstrKey += pszKey;
    wstrKey += L"\":";

    size_t pos = wstrJson.find(wstrKey);
    if (pos == std::wstring::npos)
    {
        return E_FAIL;
    }

    pos += wstrKey.length();
    while (pos < wstrJson.length() && iswspace(wstrJson[pos])) pos++;

    size_t endPos = pos;
    while (endPos < wstrJson.length() && iswdigit(wstrJson[endPos])) endPos++;
    if (endPos == pos)
    {
        return E_FAIL;
    }

    value = (DWORD)wcstoul(wstrJson.substr(pos, endPos - pos).c_str(), nullptr, 10);
    return S_OK;
}

HRESULT COIDCAuthentication::_EncryptClientSecret(PCWSTR pszSecret, std::wstring& encryptedSecret)
{
    HRESULT hr = S_OK;
    DATA_BLOB dataIn = {}, dataOut = {};
    
    dataIn.pbData = (BYTE*)pszSecret;
    dataIn.cbData = (DWORD)(wcslen(pszSecret) * sizeof(WCHAR));
    
    if (CryptProtectData(&dataIn, L"OIDCClientSecret", nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &dataOut))
    {
        // Convert to base64
        DWORD cchBase64 = 0;
        if (CryptBinaryToString(dataOut.pbData, dataOut.cbData, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &cchBase64))
        {
            PWSTR pwszBase64 = new(std::nothrow) WCHAR[cchBase64];
            if (pwszBase64)
            {
                if (CryptBinaryToString(dataOut.pbData, dataOut.cbData, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, pwszBase64, &cchBase64))
                {
                    encryptedSecret = pwszBase64;
                }
                else
                {
                    hr = HRESULT_FROM_WIN32(GetLastError());
                }
                delete[] pwszBase64;
            }
            else
            {
                hr = E_OUTOFMEMORY;
            }
        }
        else
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
        }
        
        LocalFree(dataOut.pbData);
    }
    else
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
    }
    
    return hr;
}

HRESULT COIDCAuthentication::_DecryptClientSecret(PCWSTR pszEncryptedSecret, std::wstring& secret)
{
    HRESULT hr = S_OK;
    
    // Convert from base64
    DWORD cbBinary = 0;
    if (CryptStringToBinary(pszEncryptedSecret, (DWORD)wcslen(pszEncryptedSecret), CRYPT_STRING_BASE64, nullptr, &cbBinary, nullptr, nullptr))
    {
        PBYTE pbBinary = new(std::nothrow) BYTE[cbBinary];
        if (pbBinary)
        {
            if (CryptStringToBinary(pszEncryptedSecret, (DWORD)wcslen(pszEncryptedSecret), CRYPT_STRING_BASE64, pbBinary, &cbBinary, nullptr, nullptr))
            {
                DATA_BLOB dataIn = {}, dataOut = {};
                dataIn.pbData = pbBinary;
                dataIn.cbData = cbBinary;
                
                if (CryptUnprotectData(&dataIn, nullptr, nullptr, nullptr, nullptr, 0, &dataOut))
                {
                    secret.assign((PWSTR)dataOut.pbData, dataOut.cbData / sizeof(WCHAR));
                    LocalFree(dataOut.pbData);
                }
                else
                {
                    hr = HRESULT_FROM_WIN32(GetLastError());
                }
            }
            else
            {
                hr = HRESULT_FROM_WIN32(GetLastError());
            }
            delete[] pbBinary;
        }
        else
        {
            hr = E_OUTOFMEMORY;
        }
    }
    else
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
    }
    
    return hr;
}

HRESULT COIDCAuthentication::_ValidateJWT(PCWSTR pszToken, BOOL* pbValid)
{
    // Simplified JWT validation - in production, use proper JWT library
    *pbValid = FALSE;
    
    if (!pszToken)
    {
        return E_INVALIDARG;
    }
    
    // Basic structure check (header.payload.signature)
    std::wstring wstrToken = pszToken;
    size_t firstDot = wstrToken.find(L'.');
    size_t secondDot = wstrToken.find(L'.', firstDot + 1);
    
    if (firstDot != std::wstring::npos && secondDot != std::wstring::npos)
    {
        *pbValid = TRUE; // Simplified validation
    }
    
    return S_OK;
}

HRESULT COIDCAuthentication::GetMFAMethods(PCWSTR pszAccessToken, std::vector<std::wstring>& methods)
{
    HRESULT hr = S_OK;
    
    if (!pszAccessToken || !m_bInitialized)
    {
        return E_INVALIDARG;
    }
    
    std::wstring wstrUrl = m_wstrGraphUrl + AZURE_AD_MFA_ENDPOINT;
    std::wstring wstrHeaders;
    hr = _BuildHeaders(pszAccessToken, wstrHeaders);
    
    if (SUCCEEDED(hr))
    {
        PWSTR pwszResponse = nullptr;
        hr = _MakeHTTPRequest(wstrUrl.c_str(), L"GET", wstrHeaders.c_str(), nullptr, &pwszResponse);
        
        if (SUCCEEDED(hr) && pwszResponse)
        {
            // Parse MFA methods from response
            // This is simplified - in production, parse the JSON array properly
            std::wstring wstrResponse = pwszResponse;
            if (wstrResponse.find(L"microsoftAuthenticator") != std::wstring::npos)
                methods.push_back(L"microsoftAuthenticator");
            if (wstrResponse.find(L"sms") != std::wstring::npos)
                methods.push_back(L"sms");
            if (wstrResponse.find(L"voice") != std::wstring::npos)
                methods.push_back(L"voice");
            
            CoTaskMemFree(pwszResponse);
        }
    }
    
    return hr;
}

HRESULT COIDCAuthentication::_BuildHeaders(PCWSTR pszAccessToken, std::wstring& headers)
{
    headers = L"Authorization: Bearer ";
    headers += pszAccessToken;
    headers += L"\r\nContent-Type: application/json\r\n";
    return S_OK;
}

HRESULT COIDCAuthentication::_LogAuthenticationEvent(PCWSTR pszEvent, PCWSTR pszDetails, DWORD dwEventType)
{
    CEnterpriseCompliance compliance;
    return compliance.LogEvent(pszEvent, pszDetails, dwEventType);
}

HRESULT COIDCAuthentication::_ParseAzureADError(PCWSTR pszErrorResponse, PWSTR* ppszErrorMessage)
{
    if (!pszErrorResponse || !ppszErrorMessage)
    {
        return E_INVALIDARG;
    }
    
    std::wstring wstrError;
    HRESULT hr = _ParseJSONResponse(pszErrorResponse, L"error_description", wstrError);
    
    if (SUCCEEDED(hr) && !wstrError.empty())
    {
        hr = SHStrDup(wstrError.c_str(), ppszErrorMessage);
    }
    else
    {
        hr = SHStrDup(L"Unknown authentication error", ppszErrorMessage);
    }
    
    return hr;
}

// WebView2 Interactive Authentication Implementation
HRESULT COIDCAuthentication::AuthenticateInteractive(HWND hwndParent, PWSTR* ppszAccessToken, PWSTR* ppszRefreshToken)
{
    if (!ppszAccessToken || !ppszRefreshToken || !m_bInitialized)
    {
        return E_INVALIDARG;
    }

    *ppszAccessToken = nullptr;
    *ppszRefreshToken = nullptr;

#ifdef WEBVIEW2_ENABLED
    // Build interactive authentication URL
    std::wstring authUrl;
    HRESULT hr = _BuildInteractiveAuthURL(authUrl);
    if (FAILED(hr))
    {
        return hr;
    }

    // Create and show simplified authentication dialog
    CWebView2AuthDialog authDialog;
    
    hr = authDialog.ShowDialog(hwndParent, authUrl, [this](const std::wstring& result) {
        SetAuthResult(result);
    });
    
    if (FAILED(hr))
    {
        _LogAuthenticationEvent(L"WebView2AuthFailed", L"Authentication dialog failed", NIST_EVENT_ERROR);
        return hr;
    }

    // Get authentication result from the dialog
    std::wstring authResult = authDialog.GetAuthorizationResult();
    if (authResult.empty())
    {
        _LogAuthenticationEvent(L"WebView2AuthEmpty", L"No authentication result from dialog", NIST_EVENT_ERROR);
        return E_FAIL;
    }
    
    // Parse auth code from result (simplified parsing)
    std::wstring authCode;
    size_t codePos = authResult.find(L"auth_code=");
    if (codePos != std::wstring::npos)
    {
        size_t startPos = codePos + 10; // length of "auth_code="
        size_t endPos = authResult.find(L"&", startPos);
        if (endPos == std::wstring::npos) endPos = authResult.length();
        authCode = authResult.substr(startPos, endPos - startPos);
    }

    // Exchange authorization code for tokens
    if (!authCode.empty())
    {
        hr = _ExchangeCodeForTokens(authCode.c_str(), ppszAccessToken, ppszRefreshToken);
    }
    else
    {
        _LogAuthenticationEvent(L"WebView2AuthInvalid", L"Invalid authorization code received", NIST_EVENT_ERROR);
        return E_FAIL;
    }

    if (SUCCEEDED(hr))
    {
        _LogAuthenticationEvent(L"InteractiveAuthSuccess", L"Interactive authentication completed successfully", NIST_EVENT_INFO);
    }

    return hr;
#else
    // Fallback for systems without interactive authentication
    _LogAuthenticationEvent(L"InteractiveAuthNotAvailable", L"Interactive authentication not available, using fallback", NIST_EVENT_WARNING);
    return E_NOTIMPL;
#endif
}

HRESULT COIDCAuthentication::AuthenticateWithMFA(HWND hwndParent, PCWSTR pszUsername, PWSTR* ppszAccessToken)
{
    if (!pszUsername || !ppszAccessToken || !m_bInitialized)
    {
        return E_INVALIDARG;
    }

    *ppszAccessToken = nullptr;

    // Use interactive authentication for MFA scenarios
    PWSTR pszRefreshToken = nullptr;
    HRESULT hr = AuthenticateInteractive(hwndParent, ppszAccessToken, &pszRefreshToken);

    // Clean up refresh token if not needed
    if (pszRefreshToken)
    {
        CoTaskMemFree(pszRefreshToken);
    }

    return hr;
}

HRESULT COIDCAuthentication::_BuildInteractiveAuthURL(std::wstring& authUrl)
{
    if (m_wstrTenantId.empty() || m_wstrClientId.empty())
    {
        return E_FAIL;
    }

    // Build OAuth2 authorization URL for interactive flow
    authUrl = m_wstrAuthorityUrl;
    authUrl += L"/oauth2/v2.0/authorize";
    authUrl += L"?client_id=" + m_wstrClientId;
    authUrl += L"&response_type=code";
    authUrl += L"&redirect_uri=urn:ietf:wg:oauth:2.0:oob"; // Out-of-band for desktop apps
    authUrl += L"&scope=" + std::wstring(AZURE_AD_SCOPE_USERREAD) + L"%20" + std::wstring(AZURE_AD_SCOPE_DEVICEREAD);
    authUrl += L"&response_mode=query";
    authUrl += L"&prompt=select_account"; // Ensure user selection
    
    return S_OK;
}

HRESULT COIDCAuthentication::_ExchangeCodeForTokens(PCWSTR pszAuthCode, PWSTR* ppszAccessToken, PWSTR* ppszRefreshToken)
{
    if (!pszAuthCode || !ppszAccessToken || !ppszRefreshToken)
    {
        return E_INVALIDARG;
    }

    *ppszAccessToken = nullptr;
    *ppszRefreshToken = nullptr;

    // Build token exchange URL
    std::wstring tokenUrl = m_wstrAuthorityUrl + AZURE_AD_TOKEN_ENDPOINT;
    
    // Build request body
    std::wstring requestBody = L"client_id=" + m_wstrClientId;
    requestBody += L"&grant_type=authorization_code";
    requestBody += L"&code=" + std::wstring(pszAuthCode);
    requestBody += L"&redirect_uri=urn:ietf:wg:oauth:2.0:oob";
    
    // Decrypt client secret
    std::wstring clientSecret;
    HRESULT hr = _DecryptClientSecret(m_wstrClientSecret.c_str(), clientSecret);
    if (SUCCEEDED(hr) && !clientSecret.empty())
    {
        requestBody += L"&client_secret=" + clientSecret;
    }

    // Make token exchange request
    PWSTR pszResponse = nullptr;
    hr = _MakeHTTPRequest(tokenUrl.c_str(), L"POST", 
        L"Content-Type: application/x-www-form-urlencoded\r\n", 
        requestBody.c_str(), &pszResponse);

    if (SUCCEEDED(hr) && pszResponse)
    {
        // Parse response for tokens
        std::wstring accessToken, refreshToken;
        
        hr = _ParseJSONResponse(pszResponse, L"access_token", accessToken);
        if (SUCCEEDED(hr) && !accessToken.empty())
        {
            hr = SHStrDup(accessToken.c_str(), ppszAccessToken);
            
            // Try to get refresh token (may not always be present)
            if (SUCCEEDED(_ParseJSONResponse(pszResponse, L"refresh_token", refreshToken)) && !refreshToken.empty())
            {
                SHStrDup(refreshToken.c_str(), ppszRefreshToken);
            }
        }
        
        CoTaskMemFree(pszResponse);
    }

    return hr;
}
