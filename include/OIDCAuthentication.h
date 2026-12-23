#pragma once
#include "framework.h"

// Response of the OAuth 2.0 Device Authorization endpoint (RFC 8628, section 3.2)
struct DeviceAuthorization
{
    std::wstring deviceCode;
    std::wstring userCode;
    std::wstring verificationUri;
    std::wstring verificationUriComplete;
    DWORD expiresIn = 600;   // seconds
    DWORD interval = 5;      // seconds between token polls
};

// Result of one poll of the token endpoint with the device_code grant
enum class DevicePollResult
{
    Success,        // tokens issued
    Pending,        // authorization_pending - user has not finished yet
    SlowDown,       // slow_down - increase the polling interval by 5 seconds
    Denied,         // access_denied - user refused the request
    Expired,        // expired_token - device code no longer valid
    Error           // network / protocol error
};

class COIDCAuthentication
{
public:
    COIDCAuthentication();
    ~COIDCAuthentication();

    // Initialization
    HRESULT Initialize(PCWSTR pszAuthority, PCWSTR pszClientId, PCWSTR pszClientSecret, PCWSTR pszTenantId = nullptr);

    // Scopes requested from Keycloak (settings.json oidc.scopes); "openid" is always included
    void SetScopes(const std::vector<std::wstring>& scopes);

    // Keycloak OAuth 2.0 Device Authorization Grant (RFC 8628)
    // Replaces the Resource Owner Password Credentials grant (Direct Access Grants), deprecated in Keycloak.
    // Returns E_ACCESSDENIED (invalid_client: client disabled / wrong secret),
    // HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) (device grant not enabled on the client),
    // HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER) (invalid_scope), the WinHTTP error for network/TLS
    // failures, or E_FAIL. GetLastErrorDescription() carries Keycloak's error text when there is one.
    HRESULT StartDeviceAuthorization(DeviceAuthorization& deviceAuth);
    // Keycloak Direct Access Grant (grant_type=password) for SSO-password sign-in on the tile.
    // S_OK with the access token; HRESULT_FROM_WIN32(ERROR_LOGON_FAILURE) when Keycloak refuses the user
    // (invalid_grant: wrong password, disabled account, pending required action); E_ACCESSDENIED for
    // invalid_client; HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) when Direct access grants are off on the client.
    // A network / TLS failure returns the WinHTTP error and LastFailureWasNetwork() is true.
    HRESULT AuthenticateWithPassword(PCWSTR pszUsername, PCWSTR pszPassword, PCWSTR pszOtp, std::wstring& accessToken);
    bool LastFailureWasNetwork() const { return m_bLastNetworkFailure; }

    const std::wstring& GetLastErrorCode() const { return m_wstrLastError; }
    const std::wstring& GetLastErrorDescription() const { return m_wstrLastErrorDescription; }
    DevicePollResult PollDeviceToken(PCWSTR pszDeviceCode, std::wstring& accessToken, std::wstring& errorDescription);
    HRESULT GetKeycloakUserInfo(PCWSTR pszAccessToken, std::wstring& preferredUsername, std::wstring& email, std::wstring& displayName);

    // Standard OIDC Authentication methods
    HRESULT AuthenticateUser(PCWSTR pszUsername, PCWSTR pszPassword, BOOL* pbMFACompleted);
    HRESULT ValidateAccessToken(PCWSTR pszAccessToken);
    HRESULT RefreshAccessToken(PCWSTR pszRefreshToken, PWSTR* ppszNewAccessToken);
    HRESULT ParseGroupsFromJwt(PCWSTR pszToken, std::vector<std::wstring>& groups);

    // MFA methods
    HRESULT InitiateMFA(PCWSTR pszUsername, PCWSTR pszAccessToken);
    HRESULT CompleteMFA(PCWSTR pszMFACode, PCWSTR pszAccessToken);
    HRESULT GetMFAMethods(PCWSTR pszAccessToken, std::vector<std::wstring>& methods);

    // User information
    HRESULT GetUserInfo(PCWSTR pszAccessToken, PWSTR* ppszUserJson);
    HRESULT GetUserSid(PCWSTR pszUsername, std::wstring* pwstrUserSid);
    HRESULT GetUserGroups(PCWSTR pszAccessToken, std::vector<std::wstring>& groups);

    // Device registration
    HRESULT RegisterDevice(PCWSTR pszDeviceName, PCWSTR pszPublicKey, PWSTR* ppszDeviceId);
    HRESULT UpdateDeviceKey(PCWSTR pszDeviceId, PCWSTR pszNewPublicKey);
    HRESULT DeregisterDevice(PCWSTR pszDeviceId);

    // Conditional access
    HRESULT EvaluateConditionalAccess(PCWSTR pszAccessToken, BOOL* pbCompliant);
    HRESULT GetComplianceDetails(PCWSTR pszAccessToken, PWSTR* ppszComplianceJson);

    // Token management
    HRESULT GetDeviceToken(PCWSTR pszDeviceId, PWSTR* ppszDeviceToken);
    HRESULT ValidateDeviceCompliance(PCWSTR pszDeviceToken);

    // WebView2 Interactive Authentication
    HRESULT AuthenticateInteractive(HWND hwndParent, PWSTR* ppszAccessToken, PWSTR* ppszRefreshToken);
    HRESULT AuthenticateWithMFA(HWND hwndParent, PCWSTR pszUsername, PWSTR* ppszAccessToken);

private:
    // HTTP helper methods
    HRESULT _MakeHTTPRequest(PCWSTR pszUrl, PCWSTR pszMethod, PCWSTR pszHeaders, PCWSTR pszData, PWSTR* ppszResponse);
    HRESULT _ParseJSONResponse(PCWSTR pszJson, PCWSTR pszKey, std::wstring& value);
    HRESULT _ParseJSONNumber(PCWSTR pszJson, PCWSTR pszKey, DWORD& value);
    std::wstring _BuildKeycloakEndpoint(PCWSTR pszPath) const;
    static std::wstring _UrlEncode(const std::wstring& value);
    void _AppendClientCredentials(std::wstring& body);
    HRESULT _BuildAuthenticationURL(PCWSTR pszUsername, std::wstring& url);
    HRESULT _BuildHeaders(PCWSTR pszAccessToken, std::wstring& headers);

    // Token validation
    HRESULT _ValidateJWT(PCWSTR pszToken, BOOL* pbValid);
    HRESULT _DecodeJWTPayload(PCWSTR pszToken, PWSTR* ppszPayload);
    HRESULT _VerifyJWTSignature(PCWSTR pszToken, PCWSTR pszPublicKey);

    // Encryption helpers
    HRESULT _EncryptClientSecret(PCWSTR pszSecret, std::wstring& encryptedSecret);
    HRESULT _DecryptClientSecret(PCWSTR pszEncryptedSecret, std::wstring& secret);
    HRESULT _GenerateNonce(std::wstring& nonce);

    // Error handling
    HRESULT _ParseAzureADError(PCWSTR pszErrorResponse, PWSTR* ppszErrorMessage);
    HRESULT _LogAuthenticationEvent(PCWSTR pszEvent, PCWSTR pszDetails, DWORD dwEventType);

    // WebView2 helpers
    HRESULT _BuildInteractiveAuthURL(std::wstring& authUrl);
    HRESULT _ExchangeCodeForTokens(PCWSTR pszAuthCode, PWSTR* ppszAccessToken, PWSTR* ppszRefreshToken);

    // Member variables
    std::wstring m_wstrTenantId;
    std::wstring m_wstrClientId;
    std::wstring m_wstrClientSecret;
    std::wstring m_wstrAuthorityUrl;
    std::wstring m_wstrGraphUrl;
    std::wstring m_wstrScopes;      // space-separated, built by SetScopes
    std::wstring m_wstrLastError;            // OAuth "error" of the last failed request
    std::wstring m_wstrLastErrorDescription; // OAuth "error_description" of the last failed request
    bool m_bLastNetworkFailure = false;      // last request never got an answer from Keycloak
    
    HINTERNET m_hSession;
    BOOL m_bInitialized;
    
    // Security
    CRITICAL_SECTION m_csAuth;
    std::map<std::wstring, FILETIME> m_mapTokenCache;
    
    // Compliance tracking
    DWORD m_dwFailedAuthAttempts;
    FILETIME m_ftLastAuthAttempt;
};

// Azure AD Constants
#define AZURE_AD_AUTHORITY_URL L"https://login.microsoftonline.com/"
#define AZURE_AD_GRAPH_URL L"https://graph.microsoft.com/"
#define AZURE_AD_TOKEN_ENDPOINT L"/oauth2/v2.0/token"
#define AZURE_AD_USER_ENDPOINT L"/v1.0/me"
#define AZURE_AD_DEVICE_ENDPOINT L"/v1.0/devices"
#define AZURE_AD_MFA_ENDPOINT L"/v1.0/me/authentication/methods"

// Scopes
#define AZURE_AD_SCOPE_USERREAD L"https://graph.microsoft.com/User.Read"
#define AZURE_AD_SCOPE_DEVICEREAD L"https://graph.microsoft.com/Device.Read"
#define AZURE_AD_SCOPE_DIRECTORYREAD L"https://graph.microsoft.com/Directory.Read.All"
