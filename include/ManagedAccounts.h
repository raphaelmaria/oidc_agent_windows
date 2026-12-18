#pragma once
//
// Contract shared by the Credential Provider (DLL, runs in LogonUI as SYSTEM) and the OIDC Agent
// (Windows service, runs as SYSTEM). Both sides read and write:
//
//   HKLM\SOFTWARE\OIDCCredentialProvider\ManagedAccounts\<local account>
//       KeycloakUsername  REG_SZ     preferred_username the account is bound to
//       LastLogon         REG_QWORD  FILETIME (UTC) of the last successful OIDC sign-in
//       AdminGrantedAt    REG_QWORD  FILETIME (UTC) the temporary admin grant started (absent = no grant)
//       AdminExpiresAt    REG_QWORD  FILETIME (UTC) the agent must revoke the grant
//       DisabledByAgent   REG_DWORD  1 when the agent disabled the account (user inactive in Keycloak)
//
// The key is created with SYSTEM full control and Administrators read-only, so a user who is
// temporarily admin cannot simply push their own expiry forward.
//
// This file does not use the precompiled header: it is compiled into both the DLL and the agent.
//
#include <windows.h>
#include <string>
#include <vector>

#ifndef OIDC_PROVISIONED_ACCOUNT_COMMENT
#define OIDC_PROVISIONED_ACCOUNT_COMMENT L"Provisioned by OIDC Credential Provider"
#endif

#define OIDC_MANAGED_ACCOUNTS_KEY L"SOFTWARE\\OIDCCredentialProvider\\ManagedAccounts"

namespace ManagedAccounts
{
    struct Record
    {
        std::wstring localAccount;
        std::wstring keycloakUsername;
        ULONGLONG lastLogon = 0;
        ULONGLONG adminGrantedAt = 0;
        ULONGLONG adminExpiresAt = 0;
        bool disabledByAgent = false;
        bool hasRecord = false;      // false: provisioned account with no registry entry (older build)
    };

    // 100-ns FILETIME ticks
    constexpr ULONGLONG kTicksPerHour = 36000000000ULL;

    ULONGLONG NowFileTime();

    // Called by the Credential Provider after Keycloak accepted the user, before the LSA logon.
    // Re-enables the account if the agent had disabled it (Keycloak just proved it is active).
    HRESULT RecordLogon(PCWSTR localAccount, PCWSTR keycloakUsername);

    // Adds the account to the local Administrators group (by SID, language independent) and records
    // the expiry. An unexpired grant is kept as is: signing in again does not extend it.
    HRESULT GrantAdmin(PCWSTR localAccount, DWORD hours);

    // Removes the account from Administrators and clears the grant.
    HRESULT RevokeAdmin(PCWSTR localAccount);

    // Enables / disables the local account (UF_ACCOUNTDISABLE) and tracks DisabledByAgent.
    HRESULT SetDisabledByAgent(PCWSTR localAccount, bool disable);

    bool IsLocalAdmin(PCWSTR localAccount);
    bool IsAccountDisabled(PCWSTR localAccount);
    bool IsProvisionedAccount(PCWSTR localAccount);

    HRESULT Load(PCWSTR localAccount, Record& record);

    // Every local account carrying the provisioning marker, joined with its registry record.
    HRESULT EnumerateProvisioned(std::vector<Record>& records);
}
