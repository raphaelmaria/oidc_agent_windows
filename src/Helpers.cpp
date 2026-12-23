#include "pch.h"
#include "OIDCCredentialProvider.h"
#include "OIDCCredential.h"
#include "helpers.h"
#include <comdef.h>
#include <shlwapi.h>
#include <lm.h>
#include <sddl.h>
#include <ntsecapi.h>
#define SECURITY_WIN32
#include <security.h>
#include <bcrypt.h>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shlwapi.lib")

// Helper function to get dynamic audit log path
std::wstring GetAuditLogPath()
{
    WCHAR szWindowsDir[MAX_PATH];
    GetWindowsDirectoryW(szWindowsDir, MAX_PATH);
    
    std::wstring auditLogPath = szWindowsDir;
    auditLogPath += NIST_AUDIT_LOG_SUBPATH;
    
    return auditLogPath;
}

// Helper function to get dynamic temp log path for debug logs
std::wstring GetTempLogPath()
{
    WCHAR szTempDir[MAX_PATH];
    GetTempPathW(MAX_PATH, szTempDir);
    
    std::wstring tempLogPath = szTempDir;
    tempLogPath += L"oidc_debug.log";
    
    return tempLogPath;
}

// Helper function to get a string from registry
HRESULT GetStringRegKey(HKEY hKey, const std::wstring& strValueName, std::wstring& strValue)
{
    WCHAR szBuffer[512];
    DWORD dwBufferSize = sizeof(szBuffer);
    ULONG nError = RegQueryValueExW(hKey, strValueName.c_str(), 0, NULL, (LPBYTE)szBuffer, &dwBufferSize);
    
    if (ERROR_SUCCESS == nError)
    {
        strValue = szBuffer;
        return S_OK;
    }
    
    return HRESULT_FROM_WIN32(nError);
}

// Helper function to set a string in registry
HRESULT SetStringRegKey(HKEY hKey, const std::wstring& strValueName, const std::wstring& strValue)
{
    ULONG nError = RegSetValueExW(hKey, strValueName.c_str(), 0, REG_SZ, 
                                  (LPBYTE)strValue.c_str(), 
                                  (DWORD)(strValue.length() + 1) * sizeof(WCHAR));
    
    return HRESULT_FROM_WIN32(nError);
}

// Helper function to create a GUID string
std::wstring CreateGuidString()
{
    GUID guid;
    CoCreateGuid(&guid);
    
    OLECHAR* guidString;
    StringFromCLSID(guid, &guidString);
    
    std::wstring result(guidString);
    CoTaskMemFree(guidString);
    
    return result;
}

// Helper function to copy field descriptors
HRESULT FieldDescriptorCopy(const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR& rcpfd, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* pcpfd)
{
    HRESULT hr;
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR cpfd = {};

    cpfd.dwFieldID = rcpfd.dwFieldID;
    cpfd.cpft = rcpfd.cpft;
    cpfd.pszLabel = nullptr;
    cpfd.guidFieldType = rcpfd.guidFieldType;

    if (rcpfd.pszLabel)
    {
        hr = SHStrDupW(rcpfd.pszLabel, &cpfd.pszLabel);
        if (FAILED(hr))
        {
            return hr;
        }
    }

    *pcpfd = cpfd;
    return S_OK;
}

// LSA Package resolution
HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage)
{
    if (!pulAuthPackage)
    {
        return E_POINTER;
    }
    *pulAuthPackage = 0;

    HANDLE hLsa;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    HRESULT hr = HRESULT_FROM_NT(status);
    if (SUCCEEDED(hr))
    {
        // Negotiate (as in the Microsoft sample provider): it handles local accounts itself and only uses
        // Kerberos for domain accounts. Sending a local account to the Kerberos package on a computer
        // that is not in a domain fails with STATUS_NO_LOGON_SERVERS (0xC000005E).
        LSA_STRING name;
        name.Buffer = const_cast<PCHAR>(NEGOSSP_NAME_A);
        name.Length = (USHORT)strlen(name.Buffer);
        name.MaximumLength = name.Length + 1;
        status = LsaLookupAuthenticationPackage(hLsa, &name, pulAuthPackage);
        hr = HRESULT_FROM_NT(status);
        LsaDeregisterLogonProcess(hLsa);
    }
    return hr;
}

static void UnicodeStringInit(PCWSTR pwz, UNICODE_STRING* pus)
{
    if (pwz)
    {
        pus->Length = (USHORT)(wcslen(pwz) * sizeof(WCHAR));
        pus->MaximumLength = pus->Length + sizeof(WCHAR);
        pus->Buffer = const_cast<PWSTR>(pwz);
    }
    else
    {
        pus->Length = 0;
        pus->MaximumLength = 0;
        pus->Buffer = nullptr;
    }
}

HRESULT KerbInteractiveUnlockLogonInit(PCWSTR pwzDomain, PCWSTR pwzUsername, PCWSTR pwzPassword,
                                       CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, KERB_INTERACTIVE_UNLOCK_LOGON* pkiul)
{
    if (!pkiul)
    {
        return E_POINTER;
    }
    ZeroMemory(pkiul, sizeof(*pkiul));
    // Winlogon expects the unlock message type when the workstation is being unlocked
    pkiul->Logon.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION) ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;
    UnicodeStringInit(pwzDomain, &pkiul->Logon.LogonDomainName);
    UnicodeStringInit(pwzUsername, &pkiul->Logon.UserName);
    UnicodeStringInit(pwzPassword, &pkiul->Logon.Password);
    return S_OK;
}

static void UnicodeStringPack(const UNICODE_STRING& usIn, BYTE* rgbBuffer, ULONG cbBuffer, UNICODE_STRING* pusOut, ULONG* pcbOffset)
{
    if (usIn.Buffer && usIn.Length > 0)
    {
        // The serialization is handed to LSA in another process, so Buffer must hold the offset of the
        // string from the start of the buffer, not an absolute pointer (an absolute pointer makes LSA
        // read garbage and fail with STATUS_INVALID_PARAMETER and an empty user name)
        if (*pcbOffset + usIn.MaximumLength > cbBuffer)
        {
            pusOut->Length = 0;
            pusOut->MaximumLength = 0;
            pusOut->Buffer = nullptr;
            return;
        }
        WCHAR* pwzDest = (WCHAR*)(rgbBuffer + *pcbOffset);
        CopyMemory(pwzDest, usIn.Buffer, usIn.Length);
        pwzDest[usIn.Length / sizeof(WCHAR)] = L'\0';
        pusOut->Length = usIn.Length;
        pusOut->MaximumLength = usIn.MaximumLength;
        pusOut->Buffer = (PWSTR)(ULONG_PTR)(*pcbOffset);
        *pcbOffset += usIn.MaximumLength;
    }
    else
    {
        pusOut->Length = 0;
        pusOut->MaximumLength = 0;
        pusOut->Buffer = nullptr;
    }
}

HRESULT KerbInteractiveUnlockLogonPack(const KERB_INTERACTIVE_UNLOCK_LOGON& rkiul, BYTE** prgb, DWORD* pcb)
{
    if (!prgb || !pcb)
    {
        return E_POINTER;
    }
    *prgb = nullptr;
    *pcb = 0;

    ULONG cbDomain = rkiul.Logon.LogonDomainName.MaximumLength;
    ULONG cbUser   = rkiul.Logon.UserName.MaximumLength;
    ULONG cbPass   = rkiul.Logon.Password.MaximumLength;

    ULONG cbAlloc = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + cbDomain + cbUser + cbPass;
    BYTE* rgbBuffer = (BYTE*)CoTaskMemAlloc(cbAlloc);
    if (!rgbBuffer)
    {
        return E_OUTOFMEMORY;
    }

    ZeroMemory(rgbBuffer, cbAlloc);
    KERB_INTERACTIVE_UNLOCK_LOGON* pkiulOut = (KERB_INTERACTIVE_UNLOCK_LOGON*)rgbBuffer;
    pkiulOut->Logon.MessageType = rkiul.Logon.MessageType;
    pkiulOut->LogonId = rkiul.LogonId;

    ULONG cbOffset = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    UnicodeStringPack(rkiul.Logon.LogonDomainName, rgbBuffer, cbAlloc, &pkiulOut->Logon.LogonDomainName, &cbOffset);
    UnicodeStringPack(rkiul.Logon.UserName, rgbBuffer, cbAlloc, &pkiulOut->Logon.UserName, &cbOffset);
    UnicodeStringPack(rkiul.Logon.Password, rgbBuffer, cbAlloc, &pkiulOut->Logon.Password, &cbOffset);

    *prgb = rgbBuffer;
    *pcb = cbAlloc;
    return S_OK;
}

// Local user management helpers (JIT Provisioning)
BOOL LocalUserExists(PCWSTR pszUsername)
{
    if (!pszUsername || !*pszUsername)
    {
        return FALSE;
    }
    LPUSER_INFO_1 pBuf = nullptr;
    NET_API_STATUS status = NetUserGetInfo(nullptr, pszUsername, 1, (LPBYTE*)&pBuf);
    if (status == NERR_Success)
    {
        NetApiBufferFree(pBuf);
        return TRUE;
    }
    return FALSE;
}

static HRESULT ResolveGroupNameFromSid(WELL_KNOWN_SID_TYPE sidType, std::wstring& groupName)
{
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD cbSid = sizeof(sid);
    if (!CreateWellKnownSid(sidType, nullptr, (PSID)sid, &cbSid))
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    WCHAR szName[256];
    DWORD cchName = ARRAYSIZE(szName);
    WCHAR szDomain[256];
    DWORD cchDomain = ARRAYSIZE(szDomain);
    SID_NAME_USE use;

    if (LookupAccountSidW(nullptr, (PSID)sid, szName, &cchName, szDomain, &cchDomain, &use))
    {
        groupName = szName;
        return S_OK;
    }
    return HRESULT_FROM_WIN32(GetLastError());
}

HRESULT AddUserToLocalGroupBySid(PCWSTR pszUsername, WELL_KNOWN_SID_TYPE sidType)
{
    std::wstring groupName;
    HRESULT hr = ResolveGroupNameFromSid(sidType, groupName);
    if (FAILED(hr))
    {
        return hr;
    }

    LOCALGROUP_MEMBERS_INFO_3 lmi = {};
    lmi.lgrmi3_domainandname = const_cast<LPWSTR>(pszUsername);

    NET_API_STATUS status = NetLocalGroupAddMembers(nullptr, groupName.c_str(), 3, (LPBYTE)&lmi, 1);
    if (status == NERR_Success || status == ERROR_MEMBER_IN_ALIAS)
    {
        return S_OK;
    }
    return HRESULT_FROM_WIN32(status);
}

HRESULT RemoveUserFromLocalGroupBySid(PCWSTR pszUsername, WELL_KNOWN_SID_TYPE sidType)
{
    std::wstring groupName;
    HRESULT hr = ResolveGroupNameFromSid(sidType, groupName);
    if (FAILED(hr))
    {
        return hr;
    }

    LOCALGROUP_MEMBERS_INFO_3 lmi = {};
    lmi.lgrmi3_domainandname = const_cast<LPWSTR>(pszUsername);

    NET_API_STATUS status = NetLocalGroupDelMembers(nullptr, groupName.c_str(), 3, (LPBYTE)&lmi, 1);
    if (status == NERR_Success || status == ERROR_MEMBER_NOT_IN_ALIAS)
    {
        return S_OK;
    }
    return HRESULT_FROM_WIN32(status);
}

HRESULT ProvisionLocalUser(PCWSTR pszUsername, PCWSTR pszFullName, PCWSTR pszPassword)
{
    if (!pszUsername || !*pszUsername)
    {
        return E_INVALIDARG;
    }

    if (LocalUserExists(pszUsername))
    {
        return S_OK;
    }

    USER_INFO_1 ui = {};
    ui.usri1_name = const_cast<LPWSTR>(pszUsername);
    ui.usri1_password = const_cast<LPWSTR>(pszPassword ? pszPassword : L"");
    ui.usri1_priv = USER_PRIV_USER;
    ui.usri1_home_dir = nullptr;
    ui.usri1_comment = const_cast<LPWSTR>(OIDC_PROVISIONED_ACCOUNT_COMMENT);
    ui.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD | UF_NORMAL_ACCOUNT;
    ui.usri1_script_path = nullptr;

    DWORD dwError = 0;
    NET_API_STATUS status = NetUserAdd(nullptr, 1, (LPBYTE)&ui, &dwError);
    if (status != NERR_Success && status != NERR_UserExists)
    {
        return HRESULT_FROM_WIN32(status);
    }

    // Set full name if available
    if (pszFullName && *pszFullName)
    {
        USER_INFO_1011 ui1011 = {};
        ui1011.usri1011_full_name = const_cast<LPWSTR>(pszFullName);
        NetUserSetInfo(nullptr, pszUsername, 1011, (LPBYTE)&ui1011, nullptr);
    }

    // Always add to the standard Users group (language-independent SID S-1-5-32-545)
    AddUserToLocalGroupBySid(pszUsername, WinBuiltinUsersSid);

    return S_OK;
}

HRESULT SetLocalUserPassword(PCWSTR pszUsername, PCWSTR pszNewPassword)
{
    if (!pszUsername || !pszNewPassword)
    {
        return E_INVALIDARG;
    }

    USER_INFO_1003 ui1003 = {};
    ui1003.usri1003_password = const_cast<LPWSTR>(pszNewPassword);
    NET_API_STATUS status = NetUserSetInfo(nullptr, pszUsername, 1003, (LPBYTE)&ui1003, nullptr);
    if (status == NERR_Success)
    {
        return S_OK;
    }
    return HRESULT_FROM_WIN32(status);
}

std::wstring GenerateSecureRandomPassword(DWORD length)
{
    if (length < 16) length = 16;
    const wchar_t charset[] = L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
    const size_t charsetLen = sizeof(charset) / sizeof(charset[0]) - 1;

    std::wstring password;
    password.resize(length);

    std::vector<BYTE> randomBytes(length);
    if (BCryptGenRandom(nullptr, randomBytes.data(), length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0)
    {
        for (DWORD i = 0; i < length; ++i)
        {
            password[i] = charset[randomBytes[i] % charsetLen];
        }
    }
    else
    {
        // Fallback
        for (DWORD i = 0; i < length; ++i)
        {
            password[i] = charset[(GetTickCount() + i * 31) % charsetLen];
        }
    }

    return password;
}

BOOL IsProvisionedLocalUser(PCWSTR pszUsername)
{
    if (!pszUsername || !*pszUsername)
    {
        return FALSE;
    }
    LPUSER_INFO_1 pBuf = nullptr;
    BOOL bProvisioned = FALSE;
    if (NetUserGetInfo(nullptr, pszUsername, 1, (LPBYTE*)&pBuf) == NERR_Success)
    {
        bProvisioned = pBuf->usri1_comment && wcscmp(pBuf->usri1_comment, OIDC_PROVISIONED_ACCOUNT_COMMENT) == 0;
        NetApiBufferFree(pBuf);
    }
    return bProvisioned;
}

std::wstring GenerateManagedLocalPassword()
{
    // Retry until every character class is present so it always satisfies the local complexity policy
    for (int attempt = 0; attempt < 32; ++attempt)
    {
        std::wstring password = GenerateSecureRandomPassword(32);
        bool bUpper = false, bLower = false, bDigit = false, bSpecial = false;
        for (wchar_t ch : password)
        {
            if (iswupper(ch)) bUpper = true;
            else if (iswlower(ch)) bLower = true;
            else if (iswdigit(ch)) bDigit = true;
            else bSpecial = true;
        }
        if (bUpper && bLower && bDigit && bSpecial)
        {
            return password;
        }
        SecureZeroMemory(&password[0], password.length() * sizeof(WCHAR));
    }
    return GenerateSecureRandomPassword(32) + L"Aa1!";
}

// Managed passwords live in LSA private data ("L$" = local-only secret, readable only by SYSTEM).
// The password never changes after it is created, so the user's DPAPI keys stay valid across logons.
static std::wstring ManagedPasswordKeyName(PCWSTR pszUsername)
{
    std::wstring name = L"L$OIDCCP_";
    std::wstring user = pszUsername;
    CharLowerBuffW(&user[0], (DWORD)user.length());
    return name + user;
}

static HRESULT OpenLsaPolicy(ACCESS_MASK access, LSA_HANDLE* phPolicy)
{
    LSA_OBJECT_ATTRIBUTES oa = {};
    NTSTATUS status = LsaOpenPolicy(nullptr, &oa, access, phPolicy);
    return (status == STATUS_SUCCESS) ? S_OK : HRESULT_FROM_WIN32(LsaNtStatusToWinError(status));
}

HRESULT StoreManagedPassword(PCWSTR pszUsername, PCWSTR pszPassword)
{
    if (!pszUsername || !*pszUsername || !pszPassword)
    {
        return E_INVALIDARG;
    }

    LSA_HANDLE hPolicy = nullptr;
    HRESULT hr = OpenLsaPolicy(POLICY_CREATE_SECRET, &hPolicy);
    if (FAILED(hr))
    {
        return hr;
    }

    std::wstring keyName = ManagedPasswordKeyName(pszUsername);
    LSA_UNICODE_STRING lsaKey = {};
    lsaKey.Buffer = &keyName[0];
    lsaKey.Length = (USHORT)(keyName.length() * sizeof(WCHAR));
    lsaKey.MaximumLength = lsaKey.Length;

    LSA_UNICODE_STRING lsaData = {};
    lsaData.Buffer = const_cast<PWSTR>(pszPassword);
    lsaData.Length = (USHORT)(wcslen(pszPassword) * sizeof(WCHAR));
    lsaData.MaximumLength = lsaData.Length;

    NTSTATUS status = LsaStorePrivateData(hPolicy, &lsaKey, &lsaData);
    LsaClose(hPolicy);
    return (status == STATUS_SUCCESS) ? S_OK : HRESULT_FROM_WIN32(LsaNtStatusToWinError(status));
}

HRESULT RetrieveManagedPassword(PCWSTR pszUsername, std::wstring& password)
{
    password.clear();
    if (!pszUsername || !*pszUsername)
    {
        return E_INVALIDARG;
    }

    LSA_HANDLE hPolicy = nullptr;
    HRESULT hr = OpenLsaPolicy(POLICY_GET_PRIVATE_INFORMATION, &hPolicy);
    if (FAILED(hr))
    {
        return hr;
    }

    std::wstring keyName = ManagedPasswordKeyName(pszUsername);
    LSA_UNICODE_STRING lsaKey = {};
    lsaKey.Buffer = &keyName[0];
    lsaKey.Length = (USHORT)(keyName.length() * sizeof(WCHAR));
    lsaKey.MaximumLength = lsaKey.Length;

    PLSA_UNICODE_STRING pData = nullptr;
    NTSTATUS status = LsaRetrievePrivateData(hPolicy, &lsaKey, &pData);
    LsaClose(hPolicy);
    if (status != STATUS_SUCCESS)
    {
        return HRESULT_FROM_WIN32(LsaNtStatusToWinError(status));
    }

    if (pData && pData->Buffer && pData->Length)
    {
        password.assign(pData->Buffer, pData->Length / sizeof(WCHAR));
        SecureZeroMemory(pData->Buffer, pData->Length);
    }
    if (pData)
    {
        LsaFreeMemory(pData);
    }
    return password.empty() ? E_FAIL : S_OK;
}

// Remove the managed password once the account uses the user's SSO password: the SSO password itself
// is never stored on the machine (LSA secrets are readable by SYSTEM, i.e. by any local administrator).
HRESULT DeleteManagedPassword(PCWSTR pszUsername)
{
    if (!pszUsername || !*pszUsername)
    {
        return E_INVALIDARG;
    }

    LSA_HANDLE hPolicy = nullptr;
    HRESULT hr = OpenLsaPolicy(POLICY_CREATE_SECRET, &hPolicy);
    if (FAILED(hr))
    {
        return hr;
    }

    std::wstring keyName = ManagedPasswordKeyName(pszUsername);
    LSA_UNICODE_STRING lsaKey = {};
    lsaKey.Buffer = &keyName[0];
    lsaKey.Length = (USHORT)(keyName.length() * sizeof(WCHAR));
    lsaKey.MaximumLength = lsaKey.Length;

    // A null data pointer deletes the secret
    NTSTATUS status = LsaStorePrivateData(hPolicy, &lsaKey, nullptr);
    LsaClose(hPolicy);
    if (status == STATUS_SUCCESS || status == STATUS_OBJECT_NAME_NOT_FOUND)
    {
        return S_OK;
    }
    return HRESULT_FROM_WIN32(LsaNtStatusToWinError(status));
}

// True when pszPassword is the current password of the local account (network logon, no profile load)
BOOL LocalPasswordMatches(PCWSTR pszUsername, PCWSTR pszPassword)
{
    if (!pszUsername || !*pszUsername || !pszPassword)
    {
        return FALSE;
    }

    HANDLE hToken = nullptr;
    if (LogonUserW(pszUsername, L".", pszPassword, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &hToken))
    {
        CloseHandle(hToken);
        return TRUE;
    }
    return FALSE;
}

// Change (not reset) the password when the old one is known: Windows then re-protects the user's DPAPI
// master keys with the new password instead of losing access to them.
HRESULT ChangeLocalUserPassword(PCWSTR pszUsername, PCWSTR pszOldPassword, PCWSTR pszNewPassword)
{
    if (!pszUsername || !*pszUsername || !pszOldPassword || !pszNewPassword)
    {
        return E_INVALIDARG;
    }

    // A null domain means "the caller's logon domain", which for LogonUI (SYSTEM) is not the local SAM and
    // fails with ERROR_CANT_ACCESS_DOMAIN_INFO (1351): name this computer explicitly
    WCHAR szComputer[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD cchComputer = ARRAYSIZE(szComputer);
    PCWSTR pszDomain = GetComputerNameW(szComputer, &cchComputer) ? szComputer : nullptr;
    NET_API_STATUS status = NetUserChangePassword(pszDomain, pszUsername, pszOldPassword, pszNewPassword);
    return (status == NERR_Success) ? S_OK : HRESULT_FROM_WIN32(status);
}
