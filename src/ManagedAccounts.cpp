// Shared between the Credential Provider DLL and the OIDC Agent service. No precompiled header.
#include "../include/ManagedAccounts.h"
#include <lm.h>
#include <sddl.h>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")

namespace
{
    // SYSTEM: full control. Administrators: read. Protected from inheritance.
    const wchar_t kKeySddl[] = L"D:PAI(A;OICI;KA;;;SY)(A;OICI;KR;;;BA)";

    std::wstring AccountKeyPath(PCWSTR localAccount)
    {
        std::wstring name = localAccount;
        CharLowerBuffW(&name[0], (DWORD)name.length());
        return std::wstring(OIDC_MANAGED_ACCOUNTS_KEY) + L"\\" + name;
    }

    HRESULT OpenAccountKey(PCWSTR localAccount, bool create, HKEY* phKey)
    {
        *phKey = nullptr;
        if (!localAccount || !*localAccount)
        {
            return E_INVALIDARG;
        }
        std::wstring path = AccountKeyPath(localAccount);
        LSTATUS status;
        if (create)
        {
            SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, FALSE };
            PSECURITY_DESCRIPTOR psd = nullptr;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(kKeySddl, SDDL_REVISION_1, &psd, nullptr))
            {
                sa.lpSecurityDescriptor = psd;
            }
            // Parent first, so it carries the protected ACL as well
            HKEY hParent = nullptr;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, OIDC_MANAGED_ACCOUNTS_KEY, 0, nullptr, 0, KEY_READ,
                                psd ? &sa : nullptr, &hParent, nullptr) == ERROR_SUCCESS)
            {
                RegCloseKey(hParent);
            }
            status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, nullptr, 0, KEY_READ | KEY_WRITE,
                                     psd ? &sa : nullptr, phKey, nullptr);
            if (psd)
            {
                LocalFree(psd);
            }
        }
        else
        {
            status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ | KEY_WRITE, phKey);
        }
        return HRESULT_FROM_WIN32(status);
    }

    void SetQword(HKEY hKey, PCWSTR name, ULONGLONG value)
    {
        RegSetValueExW(hKey, name, 0, REG_QWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    }

    ULONGLONG GetQword(HKEY hKey, PCWSTR name)
    {
        ULONGLONG value = 0;
        DWORD cb = sizeof(value);
        if (RegGetValueW(hKey, nullptr, name, RRF_RT_REG_QWORD, nullptr, &value, &cb) != ERROR_SUCCESS)
        {
            return 0;
        }
        return value;
    }

    // Builtin Administrators group name in the local language (S-1-5-32-544)
    bool AdministratorsGroupName(std::wstring& name)
    {
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD cbSid = sizeof(sid);
        if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, (PSID)sid, &cbSid))
        {
            return false;
        }
        WCHAR szName[256], szDomain[256];
        DWORD cchName = ARRAYSIZE(szName), cchDomain = ARRAYSIZE(szDomain);
        SID_NAME_USE use;
        if (!LookupAccountSidW(nullptr, (PSID)sid, szName, &cchName, szDomain, &cchDomain, &use))
        {
            return false;
        }
        name = szName;
        return true;
    }

    bool LookupLocalAccountSid(PCWSTR localAccount, std::vector<BYTE>& sid)
    {
        WCHAR computer[MAX_COMPUTERNAME_LENGTH + 1];
        DWORD cchComputer = ARRAYSIZE(computer);
        if (!GetComputerNameW(computer, &cchComputer))
        {
            return false;
        }
        // Qualify with the machine name so a domain account with the same name is never matched
        std::wstring qualified = std::wstring(computer) + L"\\" + localAccount;
        DWORD cbSid = 0, cchDomain = 0;
        SID_NAME_USE use;
        LookupAccountNameW(nullptr, qualified.c_str(), nullptr, &cbSid, nullptr, &cchDomain, &use);
        if (cbSid == 0)
        {
            return false;
        }
        sid.resize(cbSid);
        std::wstring domain(cchDomain, L'\0');
        return LookupAccountNameW(nullptr, qualified.c_str(), sid.data(), &cbSid, &domain[0], &cchDomain, &use) != FALSE;
    }

    HRESULT ChangeAdminMembership(PCWSTR localAccount, bool add)
    {
        std::wstring group;
        if (!AdministratorsGroupName(group))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        std::vector<BYTE> sid;
        if (!LookupLocalAccountSid(localAccount, sid))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        LOCALGROUP_MEMBERS_INFO_0 member = {};
        member.lgrmi0_sid = (PSID)sid.data();
        NET_API_STATUS status = add
            ? NetLocalGroupAddMembers(nullptr, group.c_str(), 0, (LPBYTE)&member, 1)
            : NetLocalGroupDelMembers(nullptr, group.c_str(), 0, (LPBYTE)&member, 1);
        if (status == NERR_Success || status == ERROR_MEMBER_IN_ALIAS || status == ERROR_MEMBER_NOT_IN_ALIAS)
        {
            return S_OK;
        }
        return HRESULT_FROM_WIN32(status);
    }

    DWORD GetUserFlags(PCWSTR localAccount, bool* pFound)
    {
        *pFound = false;
        LPUSER_INFO_1 pInfo = nullptr;
        if (NetUserGetInfo(nullptr, localAccount, 1, (LPBYTE*)&pInfo) != NERR_Success)
        {
            return 0;
        }
        DWORD flags = pInfo->usri1_flags;
        NetApiBufferFree(pInfo);
        *pFound = true;
        return flags;
    }
}

namespace ManagedAccounts
{
    ULONGLONG NowFileTime()
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        return (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    }

    bool IsProvisionedAccount(PCWSTR localAccount)
    {
        LPUSER_INFO_1 pInfo = nullptr;
        bool provisioned = false;
        if (NetUserGetInfo(nullptr, localAccount, 1, (LPBYTE*)&pInfo) == NERR_Success)
        {
            provisioned = pInfo->usri1_comment && wcscmp(pInfo->usri1_comment, OIDC_PROVISIONED_ACCOUNT_COMMENT) == 0;
            NetApiBufferFree(pInfo);
        }
        return provisioned;
    }

    bool IsLocalAdmin(PCWSTR localAccount)
    {
        std::wstring group;
        std::vector<BYTE> sid;
        if (!AdministratorsGroupName(group) || !LookupLocalAccountSid(localAccount, sid))
        {
            return false;
        }
        bool found = false;
        LPLOCALGROUP_MEMBERS_INFO_0 pMembers = nullptr;
        DWORD entries = 0, total = 0;
        DWORD_PTR resume = 0;
        NET_API_STATUS status;
        do
        {
            status = NetLocalGroupGetMembers(nullptr, group.c_str(), 0, (LPBYTE*)&pMembers, MAX_PREFERRED_LENGTH,
                                             &entries, &total, &resume);
            if ((status == NERR_Success || status == ERROR_MORE_DATA) && pMembers)
            {
                for (DWORD i = 0; i < entries && !found; ++i)
                {
                    found = EqualSid(pMembers[i].lgrmi0_sid, (PSID)sid.data()) != FALSE;
                }
            }
            if (pMembers)
            {
                NetApiBufferFree(pMembers);
                pMembers = nullptr;
            }
        } while (status == ERROR_MORE_DATA && !found);
        return found;
    }

    bool IsAccountDisabled(PCWSTR localAccount)
    {
        bool found;
        DWORD flags = GetUserFlags(localAccount, &found);
        return found && (flags & UF_ACCOUNTDISABLE) != 0;
    }

    HRESULT RecordLogon(PCWSTR localAccount, PCWSTR keycloakUsername)
    {
        HKEY hKey;
        HRESULT hr = OpenAccountKey(localAccount, true, &hKey);
        if (FAILED(hr))
        {
            return hr;
        }
        if (keycloakUsername && *keycloakUsername)
        {
            RegSetValueExW(hKey, L"KeycloakUsername", 0, REG_SZ, reinterpret_cast<const BYTE*>(keycloakUsername),
                           (DWORD)((wcslen(keycloakUsername) + 1) * sizeof(WCHAR)));
        }
        SetQword(hKey, L"LastLogon", NowFileTime());
        RegCloseKey(hKey);

        // Keycloak has just authenticated this user, so an agent-side disable no longer applies
        Record record;
        if (SUCCEEDED(Load(localAccount, record)) && record.disabledByAgent)
        {
            hr = SetDisabledByAgent(localAccount, false);
        }
        return hr;
    }

    HRESULT GrantAdmin(PCWSTR localAccount, DWORD hours)
    {
        if (hours == 0)
        {
            hours = 24;
        }
        HKEY hKey;
        HRESULT hr = OpenAccountKey(localAccount, true, &hKey);
        if (FAILED(hr))
        {
            return hr;
        }
        ULONGLONG now = NowFileTime();
        ULONGLONG expires = GetQword(hKey, L"AdminExpiresAt");
        if (expires <= now)
        {
            SetQword(hKey, L"AdminGrantedAt", now);
            SetQword(hKey, L"AdminExpiresAt", now + static_cast<ULONGLONG>(hours) * kTicksPerHour);
        }
        RegCloseKey(hKey);
        return ChangeAdminMembership(localAccount, true);
    }

    HRESULT RevokeAdmin(PCWSTR localAccount)
    {
        HRESULT hr = ChangeAdminMembership(localAccount, false);
        HKEY hKey;
        if (SUCCEEDED(OpenAccountKey(localAccount, false, &hKey)))
        {
            RegDeleteValueW(hKey, L"AdminGrantedAt");
            RegDeleteValueW(hKey, L"AdminExpiresAt");
            RegCloseKey(hKey);
        }
        return hr;
    }

    HRESULT SetDisabledByAgent(PCWSTR localAccount, bool disable)
    {
        bool found;
        DWORD flags = GetUserFlags(localAccount, &found);
        if (!found)
        {
            return HRESULT_FROM_WIN32(NERR_UserNotFound);
        }
        DWORD newFlags = disable ? (flags | UF_ACCOUNTDISABLE) : (flags & ~UF_ACCOUNTDISABLE);
        if (newFlags != flags)
        {
            USER_INFO_1008 info = { newFlags };
            NET_API_STATUS status = NetUserSetInfo(nullptr, localAccount, 1008, (LPBYTE)&info, nullptr);
            if (status != NERR_Success)
            {
                return HRESULT_FROM_WIN32(status);
            }
        }
        HKEY hKey;
        HRESULT hr = OpenAccountKey(localAccount, true, &hKey);
        if (SUCCEEDED(hr))
        {
            if (disable)
            {
                DWORD one = 1;
                RegSetValueExW(hKey, L"DisabledByAgent", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
            }
            else
            {
                RegDeleteValueW(hKey, L"DisabledByAgent");
            }
            RegCloseKey(hKey);
        }
        return S_OK;
    }

    HRESULT Load(PCWSTR localAccount, Record& record)
    {
        record = Record();
        record.localAccount = localAccount;
        HKEY hKey;
        std::wstring path = AccountKeyPath(localAccount);
        LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey);
        if (status != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(status);
        }
        WCHAR buffer[512];
        DWORD cb = sizeof(buffer);
        if (RegGetValueW(hKey, nullptr, L"KeycloakUsername", RRF_RT_REG_SZ, nullptr, buffer, &cb) == ERROR_SUCCESS)
        {
            record.keycloakUsername = buffer;
        }
        record.lastLogon = GetQword(hKey, L"LastLogon");
        record.adminGrantedAt = GetQword(hKey, L"AdminGrantedAt");
        record.adminExpiresAt = GetQword(hKey, L"AdminExpiresAt");
        DWORD disabled = 0;
        cb = sizeof(disabled);
        if (RegGetValueW(hKey, nullptr, L"DisabledByAgent", RRF_RT_REG_DWORD, nullptr, &disabled, &cb) == ERROR_SUCCESS)
        {
            record.disabledByAgent = disabled != 0;
        }
        record.hasRecord = true;
        RegCloseKey(hKey);
        return S_OK;
    }

    HRESULT EnumerateProvisioned(std::vector<Record>& records)
    {
        records.clear();
        LPUSER_INFO_1 pUsers = nullptr;
        DWORD entries = 0, total = 0, resume = 0;
        NET_API_STATUS status;
        do
        {
            status = NetUserEnum(nullptr, 1, FILTER_NORMAL_ACCOUNT, (LPBYTE*)&pUsers, MAX_PREFERRED_LENGTH,
                                 &entries, &total, &resume);
            if ((status == NERR_Success || status == ERROR_MORE_DATA) && pUsers)
            {
                for (DWORD i = 0; i < entries; ++i)
                {
                    if (pUsers[i].usri1_comment && wcscmp(pUsers[i].usri1_comment, OIDC_PROVISIONED_ACCOUNT_COMMENT) == 0)
                    {
                        Record record;
                        if (FAILED(Load(pUsers[i].usri1_name, record)))
                        {
                            record = Record();
                            record.localAccount = pUsers[i].usri1_name;
                        }
                        records.push_back(record);
                    }
                }
            }
            if (pUsers)
            {
                NetApiBufferFree(pUsers);
                pUsers = nullptr;
            }
        } while (status == ERROR_MORE_DATA);
        return (status == NERR_Success) ? S_OK : HRESULT_FROM_WIN32(status);
    }
}
