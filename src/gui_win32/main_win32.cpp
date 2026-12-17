// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#ifdef _WIN32

#include "gui_win32/app_window_win32.hpp"

#include <commctrl.h>
#include <objbase.h>

// Enable modern Windows 10/11 Common Controls v6 visual styles without external manifest files
#ifdef _MSC_VER
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#endif

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE /*hPrevInstance*/, PWSTR /*pCmdLine*/, int nCmdShow) {
    // Opt into Per-Monitor v2 HiDPI rendering on Windows 10/11
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_WIN95_CLASSES | ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES |
                ICC_TAB_CLASSES | ICC_PROGRESS_CLASS | ICC_UPDOWN_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    Gdiplus::GdiplusStartupInput gdiplusInput;
    ULONG_PTR gdiplusToken = 0;
    Gdiplus::GdiplusStartup(&gdiplusToken, &gdiplusInput, nullptr);

    int exit_code = 1;
    {
        oer::Win32AppWindow app(hInstance);
        if (app.create_and_show(nCmdShow)) {
            exit_code = app.run_message_loop();
        }
    }

    if (gdiplusToken != 0) {
        Gdiplus::GdiplusShutdown(gdiplusToken);
    }
    if (SUCCEEDED(hr)) {
        CoUninitialize();
    }
    return exit_code;
}

#endif // _WIN32
