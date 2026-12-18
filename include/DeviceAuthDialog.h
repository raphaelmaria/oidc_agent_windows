#pragma once
#include "framework.h"
#include "OIDCAuthentication.h"

// Modal window shown on the sign-in screen during the Device Authorization Grant.
// It displays the verification URL, the user code and a QR code, and polls Keycloak in a
// background thread until the user finishes on another device, cancels, or the code expires.
//
// Returns:
//   S_OK                                   access token issued (accessToken is set)
//   HRESULT_FROM_WIN32(ERROR_CANCELLED)    user pressed Cancel / Esc
//   E_ACCESSDENIED                         user denied the request in Keycloak
//   HRESULT_FROM_WIN32(ERROR_TIMEOUT)      device code expired
//   E_FAIL                                 protocol / network error (errorMessage may be set)
HRESULT RunDeviceAuthorizationDialog(
    HWND hwndOwner,
    PCWSTR pszTitle,
    const std::shared_ptr<COIDCAuthentication>& auth,
    const DeviceAuthorization& deviceAuth,
    std::wstring& accessToken,
    std::wstring& errorMessage);
