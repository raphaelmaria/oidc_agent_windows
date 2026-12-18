#include "pch.h"
#include "DeviceAuthDialog.h"
#include "EventLogging.h"
#include "../third-party/qrcodegen/qrcodegen.hpp"

#include <atomic>
#include <strsafe.h>

#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

#define WM_APP_DEVICE_FLOW_DONE  (WM_APP + 1)
#define IDT_COUNTDOWN            1

static const wchar_t kWindowClass[] = L"OIDCDeviceAuthorizationWindow";

// State shared between the UI thread and the polling thread (kept alive by both through shared_ptr)
struct DeviceFlowContext
{
    std::shared_ptr<COIDCAuthentication> auth;
    std::wstring deviceCode;
    DWORD intervalSeconds = 5;
    ULONGLONG deadlineTick = 0;

    HANDLE hCancelEvent = nullptr;
    std::atomic<HWND> hwnd{ nullptr };

    std::mutex lock;
    DevicePollResult result = DevicePollResult::Error;
    std::wstring accessToken;
    std::wstring errorDescription;

    ~DeviceFlowContext()
    {
        if (hCancelEvent) CloseHandle(hCancelEvent);
        SecureZeroMemory(const_cast<WCHAR*>(accessToken.data()), accessToken.length() * sizeof(WCHAR));
    }
};

// Per-window UI state
struct DeviceFlowWindow
{
    std::wstring title;
    std::wstring verificationUri;
    std::wstring userCode;
    ULONGLONG deadlineTick = 0;
    std::vector<bool> qrModules;
    int qrSize = 0;
    int dpi = 96;
    HFONT hFontTitle = nullptr;
    HFONT hFontText = nullptr;
    HFONT hFontCode = nullptr;
    HWND hwndCancel = nullptr;
    bool finished = false;
    bool cancelled = false;
};

static int Scale(const DeviceFlowWindow* w, int value)
{
    return MulDiv(value, w->dpi, 96);
}

static std::string ToUtf8(const std::wstring& value)
{
    std::string out;
    int cb = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.length(), nullptr, 0, nullptr, nullptr);
    if (cb > 0)
    {
        out.resize(cb);
        WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.length(), &out[0], cb, nullptr, nullptr);
    }
    return out;
}

static DWORD WINAPI DevicePollThread(LPVOID pParam)
{
    // The thread owns one reference to the context
    std::shared_ptr<DeviceFlowContext>* pShared = static_cast<std::shared_ptr<DeviceFlowContext>*>(pParam);
    std::shared_ptr<DeviceFlowContext> ctx = *pShared;
    delete pShared;

    DWORD interval = ctx->intervalSeconds;
    DevicePollResult result = DevicePollResult::Expired;
    std::wstring token, errorDescription;

    for (;;)
    {
        if (WaitForSingleObject(ctx->hCancelEvent, interval * 1000) == WAIT_OBJECT_0)
        {
            return 0;   // cancelled by the UI - nobody is waiting for a result
        }

        if (GetTickCount64() >= ctx->deadlineTick)
        {
            result = DevicePollResult::Expired;
            break;
        }

        result = ctx->auth->PollDeviceToken(ctx->deviceCode.c_str(), token, errorDescription);
        if (result == DevicePollResult::Pending)
        {
            continue;
        }
        if (result == DevicePollResult::SlowDown)
        {
            interval += 5;   // RFC 8628 section 3.5
            continue;
        }
        break;
    }

    {
        std::lock_guard<std::mutex> guard(ctx->lock);
        ctx->result = result;
        ctx->accessToken = token;
        ctx->errorDescription = errorDescription;
    }
    SecureZeroMemory(const_cast<WCHAR*>(token.data()), token.length() * sizeof(WCHAR));

    HWND hwnd = ctx->hwnd.load();
    if (hwnd)
    {
        PostMessage(hwnd, WM_APP_DEVICE_FLOW_DONE, 0, 0);
    }
    return 0;
}

static void DrawCenteredText(HDC hdc, HFONT hFont, COLORREF color, const std::wstring& text, RECT rc, UINT extraFlags = 0)
{
    HGDIOBJ hOld = SelectObject(hdc, hFont);
    SetTextColor(hdc, color);
    DrawTextW(hdc, text.c_str(), (int)text.length(), &rc, DT_CENTER | DT_NOPREFIX | extraFlags);
    SelectObject(hdc, hOld);
}

static int MeasureTextHeight(HDC hdc, HFONT hFont, const std::wstring& text, int width)
{
    HGDIOBJ hOld = SelectObject(hdc, hFont);
    RECT rc = { 0, 0, width, 0 };
    DrawTextW(hdc, text.c_str(), (int)text.length(), &rc, DT_CENTER | DT_NOPREFIX | DT_WORDBREAK | DT_CALCRECT);
    SelectObject(hdc, hOld);
    return rc.bottom - rc.top;
}

static void PaintWindow(HWND hwnd, DeviceFlowWindow* w)
{
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT client;
    GetClientRect(hwnd, &client);
    FillRect(hdc, &client, (HBRUSH)GetStockObject(WHITE_BRUSH));
    SetBkMode(hdc, TRANSPARENT);

    const int margin = Scale(w, 24);
    const int width = (client.right - client.left) - 2 * margin;
    int y = Scale(w, 20);

    const COLORREF textColor = RGB(32, 32, 32);
    const COLORREF mutedColor = RGB(96, 96, 96);
    const COLORREF accentColor = RGB(0, 90, 158);

    // Title
    RECT rc = { margin, y, margin + width, y + Scale(w, 32) };
    DrawCenteredText(hdc, w->hFontTitle, textColor, w->title, rc, DT_SINGLELINE | DT_END_ELLIPSIS);
    y += Scale(w, 40);

    // Instructions
    std::wstring step1 = L"Escaneie o QR code com o celular ou acesse o endereço abaixo e faça login com sua conta corporativa:";
    int h = MeasureTextHeight(hdc, w->hFontText, step1, width);
    rc = { margin, y, margin + width, y + h };
    DrawCenteredText(hdc, w->hFontText, mutedColor, step1, rc, DT_WORDBREAK);
    y += h + Scale(w, 12);

    // QR code (quiet zone of 4 modules around it)
    if (w->qrSize > 0)
    {
        const int maxQr = Scale(w, 220);
        const int totalModules = w->qrSize + 8;
        const int module = (std::max)(1, maxQr / totalModules);
        const int qrPixels = module * totalModules;
        const int left = margin + (width - qrPixels) / 2;

        HBRUSH hBlack = (HBRUSH)GetStockObject(BLACK_BRUSH);
        for (int qy = 0; qy < w->qrSize; qy++)
        {
            for (int qx = 0; qx < w->qrSize; qx++)
            {
                if (w->qrModules[qy * w->qrSize + qx])
                {
                    RECT m = { left + (qx + 4) * module, y + (qy + 4) * module,
                               left + (qx + 5) * module, y + (qy + 5) * module };
                    FillRect(hdc, &m, hBlack);
                }
            }
        }
        y += qrPixels + Scale(w, 8);
    }

    // Verification URL
    h = MeasureTextHeight(hdc, w->hFontText, w->verificationUri, width);
    rc = { margin, y, margin + width, y + h };
    DrawCenteredText(hdc, w->hFontText, accentColor, w->verificationUri, rc, DT_WORDBREAK);
    y += h + Scale(w, 14);

    // User code
    std::wstring codeLabel = L"Código de verificação:";
    rc = { margin, y, margin + width, y + Scale(w, 20) };
    DrawCenteredText(hdc, w->hFontText, mutedColor, codeLabel, rc, DT_SINGLELINE);
    y += Scale(w, 22);

    rc = { margin, y, margin + width, y + Scale(w, 44) };
    DrawCenteredText(hdc, w->hFontCode, textColor, w->userCode, rc, DT_SINGLELINE | DT_VCENTER);
    y += Scale(w, 52);

    // Countdown
    ULONGLONG now = GetTickCount64();
    ULONGLONG remaining = (w->deadlineTick > now) ? (w->deadlineTick - now) / 1000 : 0;
    WCHAR szStatus[160];
    StringCchPrintfW(szStatus, ARRAYSIZE(szStatus), L"Aguardando confirmação...  O código expira em %llu:%02llu",
        remaining / 60, remaining % 60);
    rc = { margin, y, margin + width, y + Scale(w, 20) };
    DrawCenteredText(hdc, w->hFontText, mutedColor, szStatus, rc, DT_SINGLELINE);

    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK DeviceFlowWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    DeviceFlowWindow* w = reinterpret_cast<DeviceFlowWindow*>(GetWindowLongPtr(hwnd, GWLP_USERDATA));

    switch (msg)
    {
    case WM_NCCREATE:
        {
            CREATESTRUCT* pcs = reinterpret_cast<CREATESTRUCT*>(lParam);
            SetWindowLongPtr(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(pcs->lpCreateParams));
        }
        break;

    case WM_PAINT:
        if (w)
        {
            PaintWindow(hwnd, w);
            return 0;
        }
        break;

    case WM_ERASEBKGND:
        return 1;

    case WM_TIMER:
        if (wParam == IDT_COUNTDOWN)
        {
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        break;

    case WM_COMMAND:
        if (w && LOWORD(wParam) == IDCANCEL)
        {
            w->cancelled = true;
            w->finished = true;
            return 0;
        }
        break;

    case WM_CLOSE:
        if (w)
        {
            w->cancelled = true;
            w->finished = true;
        }
        return 0;

    case WM_APP_DEVICE_FLOW_DONE:
        if (w)
        {
            w->finished = true;
        }
        return 0;
    }

    return DefWindowProc(hwnd, msg, wParam, lParam);
}

HRESULT RunDeviceAuthorizationDialog(
    HWND hwndOwner,
    PCWSTR pszTitle,
    const std::shared_ptr<COIDCAuthentication>& auth,
    const DeviceAuthorization& deviceAuth,
    std::wstring& accessToken,
    std::wstring& errorMessage)
{
    accessToken.clear();
    errorMessage.clear();

    if (!auth || deviceAuth.deviceCode.empty())
    {
        return E_INVALIDARG;
    }

    HINSTANCE hInstance = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(&DeviceFlowWndProc), &hInstance);

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = DeviceFlowWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = kWindowClass;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    // ---- UI state ----
    DeviceFlowWindow w;
    w.title = (pszTitle && *pszTitle) ? pszTitle : L"Autenticação corporativa";
    w.verificationUri = deviceAuth.verificationUri;
    w.userCode = deviceAuth.userCode;
    w.deadlineTick = GetTickCount64() + (ULONGLONG)deviceAuth.expiresIn * 1000;

    // verification_uri_complete carries the code, so scanning it skips typing the code
    const std::wstring qrPayload = deviceAuth.verificationUriComplete.empty() ? deviceAuth.verificationUri : deviceAuth.verificationUriComplete;
    try
    {
        qrcodegen::QrCode qr = qrcodegen::QrCode::encodeText(ToUtf8(qrPayload).c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
        w.qrSize = qr.getSize();
        w.qrModules.resize((size_t)w.qrSize * w.qrSize);
        for (int y = 0; y < w.qrSize; y++)
            for (int x = 0; x < w.qrSize; x++)
                w.qrModules[(size_t)y * w.qrSize + x] = qr.getModule(x, y);
    }
    catch (...)
    {
        w.qrSize = 0;   // URL too long for a QR code - the text URL is still shown
    }

    HDC hdcScreen = GetDC(nullptr);
    w.dpi = hdcScreen ? GetDeviceCaps(hdcScreen, LOGPIXELSY) : 96;
    if (hdcScreen) ReleaseDC(nullptr, hdcScreen);

    auto makeFont = [&](int pt, int weight, PCWSTR face) {
        return CreateFontW(-MulDiv(pt, w.dpi, 72), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
    };
    w.hFontTitle = makeFont(15, FW_SEMIBOLD, L"Segoe UI");
    w.hFontText  = makeFont(10, FW_NORMAL, L"Segoe UI");
    w.hFontCode  = makeFont(24, FW_BOLD, L"Consolas");

    const int clientW = Scale(&w, 460);
    const int clientH = Scale(&w, 610);
    const DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    const DWORD exStyle = WS_EX_DLGMODALFRAME | WS_EX_TOPMOST;
    RECT rcWindow = { 0, 0, clientW, clientH };
    AdjustWindowRectEx(&rcWindow, style, FALSE, exStyle);
    const int winW = rcWindow.right - rcWindow.left;
    const int winH = rcWindow.bottom - rcWindow.top;

    // Center on the owner's monitor (the sign-in screen)
    HMONITOR hMon = MonitorFromWindow(hwndOwner, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi = { sizeof(mi) };
    GetMonitorInfo(hMon, &mi);
    const int x = mi.rcWork.left + ((mi.rcWork.right - mi.rcWork.left) - winW) / 2;
    const int y = mi.rcWork.top + ((mi.rcWork.bottom - mi.rcWork.top) - winH) / 2;

    HWND hwnd = CreateWindowExW(exStyle, kWindowClass, w.title.c_str(), style,
        x, y, winW, winH, hwndOwner, nullptr, hInstance, &w);
    if (!hwnd)
    {
        HRESULT hrCreate = HRESULT_FROM_WIN32(GetLastError());
        DeleteObject(w.hFontTitle); DeleteObject(w.hFontText); DeleteObject(w.hFontCode);
        return hrCreate;
    }

    const int btnW = Scale(&w, 120), btnH = Scale(&w, 32);
    w.hwndCancel = CreateWindowExW(0, L"BUTTON", L"Cancelar", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        (clientW - btnW) / 2, clientH - btnH - Scale(&w, 18), btnW, btnH, hwnd, (HMENU)(INT_PTR)IDCANCEL, hInstance, nullptr);
    SendMessage(w.hwndCancel, WM_SETFONT, (WPARAM)w.hFontText, TRUE);

    // ---- Polling thread ----
    auto ctx = std::make_shared<DeviceFlowContext>();
    ctx->auth = auth;
    ctx->deviceCode = deviceAuth.deviceCode;
    ctx->intervalSeconds = (std::max)(deviceAuth.interval, (DWORD)1);
    ctx->deadlineTick = w.deadlineTick;
    ctx->hCancelEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ctx->hwnd = hwnd;

    HANDLE hThread = nullptr;
    if (ctx->hCancelEvent)
    {
        auto* pThreadRef = new std::shared_ptr<DeviceFlowContext>(ctx);
        hThread = CreateThread(nullptr, 0, DevicePollThread, pThreadRef, 0, nullptr);
        if (!hThread)
        {
            delete pThreadRef;
        }
    }
    if (!hThread)
    {
        DestroyWindow(hwnd);
        DeleteObject(w.hFontTitle); DeleteObject(w.hFontText); DeleteObject(w.hFontCode);
        return E_FAIL;
    }

    // ---- Modal loop ----
    if (hwndOwner) EnableWindow(hwndOwner, FALSE);
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
    SetFocus(w.hwndCancel);
    SetTimer(hwnd, IDT_COUNTDOWN, 1000, nullptr);

    MSG msg;
    bool quitReceived = false;
    while (!w.finished)
    {
        BOOL bRet = GetMessage(&msg, nullptr, 0, 0);
        if (bRet == 0) { quitReceived = true; w.cancelled = true; break; }
        if (bRet == -1) { w.cancelled = true; break; }
        if (!IsDialogMessage(hwnd, &msg))
        {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }

    KillTimer(hwnd, IDT_COUNTDOWN);
    ctx->hwnd = nullptr;
    if (hwndOwner) EnableWindow(hwndOwner, TRUE);
    DestroyWindow(hwnd);
    DeleteObject(w.hFontTitle); DeleteObject(w.hFontText); DeleteObject(w.hFontCode);

    // Stop the poller; an in-flight HTTP request is bounded by the WinHTTP timeouts
    SetEvent(ctx->hCancelEvent);
    WaitForSingleObject(hThread, 20000);
    CloseHandle(hThread);

    if (quitReceived)
    {
        PostQuitMessage((int)msg.wParam);
    }

    if (w.cancelled)
    {
        WriteEventLog(EVENTLOG_INFORMATION_TYPE, L"RunDeviceAuthorizationDialog: cancelled by the user");
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }

    std::lock_guard<std::mutex> guard(ctx->lock);
    errorMessage = ctx->errorDescription;
    switch (ctx->result)
    {
    case DevicePollResult::Success:
        accessToken = ctx->accessToken;
        return S_OK;
    case DevicePollResult::Denied:
        return E_ACCESSDENIED;
    case DevicePollResult::Expired:
        return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    default:
        return E_FAIL;
    }
}
