#pragma once
#include "framework.h"
#include <string>

// Dynamic path helper functions
std::wstring GetAuditLogPath();
std::wstring GetTempLogPath();

// Helper function declarations
HRESULT GetStringRegKey(HKEY hKey, const std::wstring& strValueName, std::wstring& strValue);
HRESULT SetStringRegKey(HKEY hKey, const std::wstring& strValueName, const std::wstring& strValue);
std::wstring CreateGuidString();
HRESULT FieldDescriptorCopy(const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR& rcpfd, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* pcpfd);
HRESULT KerbInteractiveUnlockLogonInit(PCWSTR pwzDomain, PCWSTR pwzUsername, PCWSTR pwzPassword, KERB_INTERACTIVE_UNLOCK_LOGON* pkiul);
HRESULT KerbInteractiveUnlockLogonPack(const KERB_INTERACTIVE_UNLOCK_LOGON& rkiul, BYTE** prgb, DWORD* pcb);
HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage);

// Local User Account Provisioning & Group Management (JIT Provisioning)
BOOL LocalUserExists(PCWSTR pszUsername);
HRESULT ProvisionLocalUser(PCWSTR pszUsername, PCWSTR pszFullName, PCWSTR pszPassword);
HRESULT AddUserToLocalGroupBySid(PCWSTR pszUsername, WELL_KNOWN_SID_TYPE sidType);
HRESULT RemoveUserFromLocalGroupBySid(PCWSTR pszUsername, WELL_KNOWN_SID_TYPE sidType);
HRESULT SetLocalUserPassword(PCWSTR pszUsername, PCWSTR pszNewPassword);
std::wstring GenerateSecureRandomPassword(DWORD length = 24);

// Managed local passwords for device-flow sign-in (the Keycloak password is never known to Windows)
#define OIDC_PROVISIONED_ACCOUNT_COMMENT L"Provisioned by OIDC Credential Provider"
BOOL IsProvisionedLocalUser(PCWSTR pszUsername);
std::wstring GenerateManagedLocalPassword();
HRESULT StoreManagedPassword(PCWSTR pszUsername, PCWSTR pszPassword);
HRESULT RetrieveManagedPassword(PCWSTR pszUsername, std::wstring& password);

// Resource IDs
#define IDB_TILE_IMAGE 101