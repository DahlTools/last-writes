// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#ifdef _WIN32

#include "gui_win32/app_window_win32.hpp"

#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"
#include "core/platform_utils.hpp"
#include "core/scan_session.hpp"

#include <shellapi.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <uxtheme.h>
#include <vsstyle.h>
#include <windowsx.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace oer {

namespace {

constexpr UINT WM_APP_UI_TASK = WM_APP + 1;
constexpr UINT_PTR TIMER_LIVE_FLUSH = 1001;

// Control & Menu command IDs
enum CmdId : WORD {
    ID_MENU_OPEN_IMAGE = 100,
    ID_MENU_SAVE_SCAN,
    ID_MENU_LOAD_SCAN,
    ID_MENU_EXPORT_CSV,
    ID_MENU_CLONE_DRIVE,
    ID_MENU_ELEVATE,
    ID_MENU_EXIT,

    ID_OPT_FS_META = 200,
    ID_OPT_EXT4_JOURNAL,
    ID_OPT_RAW_CARVE,
    ID_OPT_TEXT_NOEXT,
    ID_OPT_LIVE_FILES,
    ID_OPT_BAD_SECTOR_TOL,
    ID_OPT_SKIP_BASE, // 206..211 (6 skip sizes)
    ID_OPT_RETRY_BASE = 220, // 220..225 (0..5 retries)
    ID_OPT_DIALOG = 240,

    ID_VIEW_GOOD_ONLY = 300,
    ID_VIEW_LARGE_ONLY,
    ID_VIEW_NOEXT_ONLY,
    ID_VIEW_SELECT_ALL,
    ID_VIEW_CLEAR_SEL,
    ID_VIEW_EXPAND_ALL,
    ID_VIEW_COLLAPSE_ALL,
    ID_VIEW_TOGGLE_INSPECTOR,

    ID_HELP_ABOUT = 400,

    // Child widget IDs
    IDC_COMBO_DEVICE = 1000,
    IDC_BTN_REFRESH,
    IDC_BTN_ELEVATE,
    IDC_BTN_OPTIONS,
    IDC_BTN_SCAN,
    IDC_BTN_STOP,
    IDC_BTN_RECOVER,

    IDC_EDIT_SEARCH,
    IDC_COMBO_CATEGORY,
    IDC_BTN_FILTERS,
    IDC_BTN_INSPECTOR,

    IDC_LISTVIEW_TREE,
    IDC_TAB_INSPECTOR,

    IDC_BTN_HEX_START,
    IDC_BTN_HEX_PREV,
    IDC_BTN_HEX_NEXT,
    IDC_BTN_HEX_TAIL,
    IDC_EDIT_HEX_GOTO,
    IDC_BTN_HEX_GO
};

constexpr uint32_t kSkipSizes[6] = {
    512U,
    4U * 1024U,
    64U * 1024U,
    256U * 1024U,
    1024U * 1024U,
    4U * 1024U * 1024U
};

const char* kSkipLabels[6] = {
    "512 B (Max precision)",
    "4 KB (1 block)",
    "64 KB (Balanced)",
    "256 KB (Fast)",
    "1 MB (Damaged zones)",
    "4 MB (Severe damage)"
};

std::wstring to_wide(std::string_view s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring w(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), needed);
    return w;
}

std::string to_utf8(std::wstring_view ws) {
    if (ws.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                     nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), needed, nullptr, nullptr);
    return out;
}

// Convert UTF-8 text (LF or CRLF, sanitizing invalid bytes/embedded NULs) to UTF-16 CRLF for Win32 EDIT controls
std::wstring to_edit_crlf_wide(const char* raw, size_t len) {
    std::string clean;
    clean.reserve(len + len / 16);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c == '\0') {
            clean.push_back(' ');
        } else if (c == '\n') {
            if (i == 0 || raw[i - 1] != '\r') {
                clean.push_back('\r');
            }
            clean.push_back('\n');
        } else {
            clean.push_back(static_cast<char>(c));
        }
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, clean.data(), static_cast<int>(clean.size()), nullptr, 0);
    UINT cp = CP_UTF8;
    if (needed <= 0 && !clean.empty()) {
        cp = 1252; // Fallback if text snippet had non-UTF8 Latin-1 bytes
        needed = MultiByteToWideChar(cp, 0, clean.data(), static_cast<int>(clean.size()), nullptr, 0);
    }
    if (needed <= 0) return {};
    std::wstring w(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(cp, 0, clean.data(), static_cast<int>(clean.size()), w.data(), needed);
    return w;
}

std::string get_window_utf8(HWND h) {
    if (!h) return {};
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring w(static_cast<size_t>(len), L'\0');
    GetWindowTextW(h, w.data(), len + 1);
    return to_utf8(w);
}

void set_window_utf8(HWND h, std::string_view s) {
    if (!h) return;
    std::wstring w = to_wide(s);
    SetWindowTextW(h, w.c_str());
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

int compare_ci(const std::string& a, const std::string& b) {
    size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(a[i])));
        unsigned char cb = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(b[i])));
        if (ca < cb) return -1;
        if (ca > cb) return 1;
    }
    if (a.size() < b.size()) return -1;
    if (a.size() > b.size()) return 1;
    return 0;
}

bool is_special_group(const std::string& name) {
    return !name.empty() && name.front() == '[' && name.back() == ']';
}

int status_rank(const RecoveredFile& f) {
    if (!f.has_data) return 5;
    if (!f.is_deleted) return 2;
    if (f.incomplete_extents) return 3;
    if (f.overwritten_blocks > 0 || f.possibly_overwritten) return 4;
    if (f.size_estimated) return 1;
    return 0; // Good
}

std::string status_for_file(const RecoveredFile& f) {
    if (!f.has_data) return "Metadata Only";
    if (!f.is_deleted) return "Existing";
    if (f.incomplete_extents) {
        return "Incomplete (" + format_bytes(f.mapped_bytes) + " / " + format_bytes(f.size_bytes) + ")";
    }
    if (f.overwritten_blocks > 0 && f.total_data_blocks > 0) {
        double pct = 100.0 * static_cast<double>(f.overwritten_blocks) /
                     static_cast<double>(f.total_data_blocks);
        char buf[64];
        if (pct < 0.1) {
            std::snprintf(buf, sizeof(buf), "Overwritten (%llu blk, <0.1%%)",
                          static_cast<unsigned long long>(f.overwritten_blocks));
        } else {
            std::snprintf(buf, sizeof(buf), "Overwritten (%.1f%%)", pct);
        }
        return std::string(buf);
    }
    if (f.possibly_overwritten) return "Possibly Overwritten";
    if (f.size_estimated) return "Carved (Est. Size)";
    return "Good";
}

bool file_matches_filters(const RecoveredFile& f, const WinActiveFilters& flt) {
    if (!f.is_deleted && !flt.show_existing) return false;
    if (flt.category_index > 0) {
        FileCategory target = static_cast<FileCategory>(flt.category_index - 1);
        if (f.category != target) return false;
    }
    if (flt.good_only && status_rank(f) != 0) return false;
    if (flt.large_only && f.size_bytes < 100ULL * 1024 * 1024) return false;
    if (flt.extensionless_only && f.name.find('.') != std::string::npos) return false;
    if (flt.query_lower.empty()) return true;

    std::string hay = to_lower_ascii(f.name + " " + f.full_path + " " + f.detected_type);
    if (f.inode > 0) hay += " " + std::to_string(f.inode);
    return hay.find(flt.query_lower) != std::string::npos;
}

bool node_matches_filters(const TreeNode& node, const WinActiveFilters& flt) {
    if (node.is_directory) {
        for (const auto& ch : node.children) {
            if (node_matches_filters(*ch, flt)) return true;
        }
        return false;
    }
    if (!node.file) return false;
    return file_matches_filters(*node.file, flt);
}

bool compare_win_tree_items(const std::unique_ptr<WinTreeItem>& a_ptr,
                            const std::unique_ptr<WinTreeItem>& b_ptr,
                            const WinSortState& st) {
    if (!a_ptr || !b_ptr || !a_ptr->node || !b_ptr->node) return false;
    const auto& na = *a_ptr->node;
    const auto& nb = *b_ptr->node;

    if (na.is_directory != nb.is_directory) {
        return na.is_directory; // Directories always above files
    }

    int cmp = 0;
    if (na.is_directory) {
        if (st.column == WinSortColumn::Size) {
            if (na.total_size < nb.total_size) cmp = -1;
            else if (na.total_size > nb.total_size) cmp = 1;
            else cmp = compare_ci(na.name, nb.name);
        } else {
            bool sa = is_special_group(na.name);
            bool sb = is_special_group(nb.name);
            if (st.column == WinSortColumn::Name && sa != sb) {
                return !sa; // Reconstructed folders above [Orphaned]/[Raw Carved]
            }
            cmp = compare_ci(na.name, nb.name);
        }
    } else if (na.file && nb.file) {
        const auto& fa = *na.file;
        const auto& fb = *nb.file;
        switch (st.column) {
            case WinSortColumn::Name:
                cmp = compare_ci(fa.name, fb.name);
                break;
            case WinSortColumn::Size:
                if (fa.size_bytes < fb.size_bytes) cmp = -1;
                else if (fa.size_bytes > fb.size_bytes) cmp = 1;
                break;
            case WinSortColumn::Inode:
                if (fa.inode < fb.inode) cmp = -1;
                else if (fa.inode > fb.inode) cmp = 1;
                break;
            case WinSortColumn::DetectedType:
                cmp = compare_ci(fa.detected_type, fb.detected_type);
                break;
            case WinSortColumn::RecoverySource:
                cmp = compare_ci(recovery_source_name(fa.source), recovery_source_name(fb.source));
                break;
            case WinSortColumn::Status: {
                int ra = status_rank(fa);
                int rb = status_rank(fb);
                if (ra != rb) cmp = (ra < rb) ? -1 : 1;
                else cmp = compare_ci(status_for_file(fa), status_for_file(fb));
                break;
            }
            case WinSortColumn::Timestamp: {
                uint64_t ta = fa.dtime ? fa.dtime : fa.mtime;
                uint64_t tb = fb.dtime ? fb.dtime : fb.mtime;
                if (ta < tb) cmp = -1;
                else if (ta > tb) cmp = 1;
                break;
            }
        }
        if (cmp == 0) cmp = compare_ci(fa.name, fb.name);
        if (cmp == 0 && fa.id != fb.id) cmp = (fa.id < fb.id) ? -1 : 1;
    }

    return st.ascending ? (cmp < 0) : (cmp > 0);
}

std::vector<std::string> split_path_components(const std::string& path) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : path) {
        if (c == '/' || c == '\\') {
            if (!cur.empty()) {
                parts.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

} // namespace

Win32AppWindow::Win32AppWindow(HINSTANCE hinst) : hinst_(hinst) {
    root_item_ = std::make_unique<WinTreeItem>();
}

Win32AppWindow::~Win32AppWindow() {
    cancel_flag_.store(true);
    if (worker_.joinable()) {
        worker_.join();
    }
    if (device_worker_.joinable()) {
        device_worker_.join();
    }
    preview_gdi_image_.reset();
    if (preview_img_stream_) {
        preview_img_stream_->Release();
        preview_img_stream_ = nullptr;
    }
    if (ui_font_) DeleteObject(ui_font_);
    if (bold_font_) DeleteObject(bold_font_);
    if (mono_font_) DeleteObject(mono_font_);
}

int Win32AppWindow::px(int logical_px) const {
    return MulDiv(logical_px, static_cast<int>(dpi_), 96);
}

bool Win32AppWindow::is_running_as_admin() const {
    BOOL is_admin = FALSE;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_group = nullptr;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(nullptr, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin != FALSE;
}

void Win32AppWindow::rebuild_fonts() {
    if (ui_font_) DeleteObject(ui_font_);
    if (bold_font_) DeleteObject(bold_font_);
    if (mono_font_) DeleteObject(mono_font_);

    int ui_h = -MulDiv(9, static_cast<int>(dpi_), 72);
    int mono_h = -MulDiv(10, static_cast<int>(dpi_), 72);

    ui_font_ = CreateFontW(ui_h, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    bold_font_ = CreateFontW(ui_h, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    mono_font_ = CreateFontW(mono_h, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    if (!hwnd_) return;
    HWND all_ui[] = {
        lbl_source_, combo_device_, btn_refresh_, btn_elevate_, btn_options_,
        btn_scan_, btn_stop_, btn_recover_, edit_search_, combo_category_,
        btn_filters_, btn_inspector_, lbl_selection_, listview_, tab_inspector_,
        lbl_preview_info_, lbl_hex_info_, btn_hex_start_, btn_hex_prev_,
        btn_hex_next_, btn_hex_tail_, edit_hex_goto_, btn_hex_go_,
        lbl_details_, lbl_status_
    };
    for (HWND h : all_ui) {
        if (h) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(ui_font_), TRUE);
    }
    if (btn_scan_) SendMessageW(btn_scan_, WM_SETFONT, reinterpret_cast<WPARAM>(bold_font_), TRUE);
    if (btn_recover_) SendMessageW(btn_recover_, WM_SETFONT, reinterpret_cast<WPARAM>(bold_font_), TRUE);
    if (edit_preview_text_) SendMessageW(edit_preview_text_, WM_SETFONT, reinterpret_cast<WPARAM>(mono_font_), TRUE);
    if (edit_hex_dump_) SendMessageW(edit_hex_dump_, WM_SETFONT, reinterpret_cast<WPARAM>(mono_font_), TRUE);
}

bool Win32AppWindow::create_and_show(int nCmdShow) {
    static constexpr const wchar_t* kMainClass = L"LastWritesMainWindow";
    static constexpr const wchar_t* kCanvasClass = L"LastWritesPreviewCanvas";

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hinst_;
    wc.hIcon = static_cast<HICON>(LoadImageW(hinst_, MAKEINTRESOURCEW(101), IMAGE_ICON,
                                             GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    if (!wc.hIcon) wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hIconSm = static_cast<HICON>(LoadImageW(hinst_, MAKEINTRESOURCEW(101), IMAGE_ICON,
                                               GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    if (!wc.hIconSm) wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kMainClass;
    RegisterClassExW(&wc);

    WNDCLASSEXW cwc{};
    cwc.cbSize = sizeof(cwc);
    cwc.style = CS_HREDRAW | CS_VREDRAW;
    cwc.lpfnWndProc = PreviewCanvasProc;
    cwc.hInstance = hinst_;
    cwc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cwc.hbrBackground = nullptr;
    cwc.lpszClassName = kCanvasClass;
    RegisterClassExW(&cwc);

    create_menus();

    std::wstring title = L"Last Writes — Ext4, NTFS, exFAT, FAT32 & Raw Recovery";
    if (is_running_as_admin()) {
        title += L"  [Administrator]";
    }

    HDC screen_dc = GetDC(nullptr);
    dpi_ = screen_dc ? static_cast<UINT>(GetDeviceCaps(screen_dc, LOGPIXELSX)) : 96;
    if (screen_dc) ReleaseDC(nullptr, screen_dc);

    hwnd_ = CreateWindowExW(
        0,
        kMainClass,
        title.c_str(),
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT,
        px(1140), px(720),
        nullptr,
        menu_bar_,
        hinst_,
        this);

    if (!hwnd_) return false;

    ShowWindow(hwnd_, nCmdShow);
    UpdateWindow(hwnd_);
    return true;
}

int Win32AppWindow::run_message_loop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd_, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return static_cast<int>(msg.wParam);
}

void Win32AppWindow::create_menus() {
    menu_bar_ = CreateMenu();

    // File Menu
    file_menu_ = CreatePopupMenu();
    AppendMenuW(file_menu_, MF_STRING, ID_MENU_OPEN_IMAGE, L"Open Disk Image (.img / .dd / .raw)...");
    AppendMenuW(file_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file_menu_, MF_STRING, ID_MENU_SAVE_SCAN, L"Save Scan Results (.lwscan)...");
    AppendMenuW(file_menu_, MF_STRING, ID_MENU_LOAD_SCAN, L"Load Scan Results (.lwscan)...");
    AppendMenuW(file_menu_, MF_STRING, ID_MENU_EXPORT_CSV, L"Export File List (CSV)...");
    AppendMenuW(file_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file_menu_, MF_STRING, ID_MENU_CLONE_DRIVE, L"Clone Drive to Image (.img) — Bad-Sector Tolerant...");
    if (!is_running_as_admin()) {
        AppendMenuW(file_menu_, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(file_menu_, MF_STRING, ID_MENU_ELEVATE, L"Restart as Administrator (for Raw PhysicalDrive Access)...");
    }
    AppendMenuW(file_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file_menu_, MF_STRING, ID_MENU_EXIT, L"Exit");
    AppendMenuW(menu_bar_, MF_POPUP, reinterpret_cast<UINT_PTR>(file_menu_), L"&File");

    // Options Menu
    options_menu_ = CreatePopupMenu();
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_DIALOG, L"Scan Engine && Bad-Sector Slider Settings...");
    AppendMenuW(options_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_FS_META, L"Filesystem Metadata (ext4 / NTFS / exFAT / FAT32)");
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_EXT4_JOURNAL, L"Deep Ext4 JBD2 Journal && Ghost Extents");
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_RAW_CARVE, L"Raw File Carving (any size, bytes to TB)");
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_TEXT_NOEXT, L"Detect Extensionless Text, Scripts && Binaries");
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_LIVE_FILES, L"Also List Existing (Non-Deleted) Files");
    AppendMenuW(options_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(options_menu_, MF_STRING, ID_OPT_BAD_SECTOR_TOL, L"Skip Unreadable Sectors && Salvage Partial Files");

    HMENU skip_sub = CreatePopupMenu();
    for (int i = 0; i < 6; ++i) {
        std::wstring lbl = to_wide(kSkipLabels[i]);
        AppendMenuW(skip_sub, MF_STRING, ID_OPT_SKIP_BASE + i, lbl.c_str());
    }
    AppendMenuW(options_menu_, MF_POPUP, reinterpret_cast<UINT_PTR>(skip_sub), L"Bad-Sector Skip Size");

    HMENU retry_sub = CreatePopupMenu();
    for (int r = 0; r <= 5; ++r) {
        std::wstring lbl = std::to_wstring(r) + (r == 1 ? L" retry (Default)" : L" retries");
        AppendMenuW(retry_sub, MF_STRING, ID_OPT_RETRY_BASE + r, lbl.c_str());
    }
    AppendMenuW(options_menu_, MF_POPUP, reinterpret_cast<UINT_PTR>(retry_sub), L"Retries per Bad Region");
    AppendMenuW(menu_bar_, MF_POPUP, reinterpret_cast<UINT_PTR>(options_menu_), L"&Options");

    // View & Selection Menu
    view_menu_ = CreatePopupMenu();
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_GOOD_ONLY, L"Filter: Good Integrity Only");
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_LARGE_ONLY, L"Filter: Large Files Only (>= 100 MB)");
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_NOEXT_ONLY, L"Filter: Extensionless Files Only");
    AppendMenuW(view_menu_, MF_STRING, ID_OPT_LIVE_FILES, L"Show Existing (Non-Deleted) Files");
    AppendMenuW(view_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_SELECT_ALL, L"Select All Visible");
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_CLEAR_SEL, L"Clear Selection");
    AppendMenuW(view_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_EXPAND_ALL, L"Expand All Folders");
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_COLLAPSE_ALL, L"Collapse All Folders");
    AppendMenuW(view_menu_, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(view_menu_, MF_STRING, ID_VIEW_TOGGLE_INSPECTOR, L"Show Preview && 64-bit Hex Inspector");
    AppendMenuW(menu_bar_, MF_POPUP, reinterpret_cast<UINT_PTR>(view_menu_), L"&View");

    // Help Menu
    HMENU help_menu = CreatePopupMenu();
    AppendMenuW(help_menu, MF_STRING, ID_HELP_ABOUT, L"&About Last Writes (GPLv3+)...");
    AppendMenuW(menu_bar_, MF_POPUP, reinterpret_cast<UINT_PTR>(help_menu), L"&Help");

    sync_menu_checks();
}

void Win32AppWindow::sync_menu_checks() {
    if (!menu_bar_) return;
    CheckMenuItem(options_menu_, ID_OPT_FS_META, MF_BYCOMMAND | (opt_fs_meta_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(options_menu_, ID_OPT_EXT4_JOURNAL, MF_BYCOMMAND | (opt_ext4_journal_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(options_menu_, ID_OPT_RAW_CARVE, MF_BYCOMMAND | (opt_raw_carve_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(options_menu_, ID_OPT_TEXT_NOEXT, MF_BYCOMMAND | (opt_text_noext_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(options_menu_, ID_OPT_LIVE_FILES, MF_BYCOMMAND | (opt_live_files_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(options_menu_, ID_OPT_BAD_SECTOR_TOL, MF_BYCOMMAND | (opt_bad_sector_tol_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuRadioItem(options_menu_, ID_OPT_SKIP_BASE, ID_OPT_SKIP_BASE + 5,
                       ID_OPT_SKIP_BASE + std::clamp(opt_skip_idx_, 0, 5), MF_BYCOMMAND);
    CheckMenuRadioItem(options_menu_, ID_OPT_RETRY_BASE, ID_OPT_RETRY_BASE + 5,
                       ID_OPT_RETRY_BASE + std::clamp<int>(static_cast<int>(opt_retries_), 0, 5), MF_BYCOMMAND);

    CheckMenuItem(view_menu_, ID_VIEW_GOOD_ONLY, MF_BYCOMMAND | (flt_good_only_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(view_menu_, ID_VIEW_LARGE_ONLY, MF_BYCOMMAND | (flt_large_only_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(view_menu_, ID_VIEW_NOEXT_ONLY, MF_BYCOMMAND | (flt_noext_only_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(view_menu_, ID_OPT_LIVE_FILES, MF_BYCOMMAND | (opt_live_files_ ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(view_menu_, ID_VIEW_TOGGLE_INSPECTOR, MF_BYCOMMAND | (show_inspector_ ? MF_CHECKED : MF_UNCHECKED));
}

void Win32AppWindow::build_child_controls() {
    dpi_ = GetDpiForWindow(hwnd_);

    // Fetch Windows Explorer system small icon list (zero external icon assets required!)
    SHFILEINFOW sfi{};
    sys_img_list_ = reinterpret_cast<HIMAGELIST>(
        SHGetFileInfoW(L"C:\\", FILE_ATTRIBUTE_DIRECTORY, &sfi, sizeof(sfi),
                       SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES));
    icon_folder_closed_ = sfi.iIcon;

    SHFILEINFOW sfi_open{};
    SHGetFileInfoW(L"C:\\", FILE_ATTRIBUTE_DIRECTORY, &sfi_open, sizeof(sfi_open),
                   SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_OPENICON | SHGFI_USEFILEATTRIBUTES);
    icon_folder_open_ = sfi_open.iIcon;

    SHFILEINFOW sfi_file{};
    SHGetFileInfoW(L"file.bin", FILE_ATTRIBUTE_NORMAL, &sfi_file, sizeof(sfi_file),
                   SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES);
    icon_generic_file_ = sfi_file.iIcon;

    // --- Row 1: Source Drive Selector & Primary Actions ---
    lbl_source_ = CreateWindowExW(0, L"STATIC", L"Source:",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, 0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    combo_device_ = CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 0, px(340), hwnd_, reinterpret_cast<HMENU>(IDC_COMBO_DEVICE), hinst_, nullptr);

    btn_refresh_ = CreateWindowExW(0, L"BUTTON", L"Refresh",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_REFRESH), hinst_, nullptr);

    if (!is_running_as_admin()) {
        btn_elevate_ = CreateWindowExW(0, L"BUTTON", L"Admin...",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_ELEVATE), hinst_, nullptr);
        SendMessageW(btn_elevate_, BCM_SETSHIELD, 0, TRUE);
    }

    btn_options_ = CreateWindowExW(0, L"BUTTON", L"Options...",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_OPTIONS), hinst_, nullptr);

    btn_scan_ = CreateWindowExW(0, L"BUTTON", L"Scan",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_SCAN), hinst_, nullptr);

    btn_stop_ = CreateWindowExW(0, L"BUTTON", L"Stop",
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_STOP), hinst_, nullptr);

    btn_recover_ = CreateWindowExW(0, L"BUTTON", L"Recover...",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_DISABLED | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_RECOVER), hinst_, nullptr);

    // --- Row 2: Live Search, Category, Filters & Tree Popover, Inspector Toggle ---
    edit_search_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_EDIT_SEARCH), hinst_, nullptr);
    SendMessageW(edit_search_, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"Search name, path, type, or inode..."));

    combo_category_ = CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 0, px(300), hwnd_, reinterpret_cast<HMENU>(IDC_COMBO_CATEGORY), hinst_, nullptr);
    const wchar_t* categories[] = {
        L"All Types", L"Documents", L"Images", L"Videos", L"Audio",
        L"Archives", L"Databases", L"Executables", L"Disk Images",
        L"Scripts & Text", L"Other"
    };
    for (const wchar_t* cat : categories) {
        SendMessageW(combo_category_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(cat));
    }
    SendMessageW(combo_category_, CB_SETCURSEL, 0, 0);

    btn_filters_ = CreateWindowExW(0, L"BUTTON", L"Filters & Tree \u25BE",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_FILTERS), hinst_, nullptr);

    btn_inspector_ = CreateWindowExW(0, L"BUTTON", L"Inspector",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX | BS_PUSHLIKE,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_INSPECTOR), hinst_, nullptr);

    lbl_selection_ = CreateWindowExW(0, L"STATIC", L"0 selected",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE | SS_RIGHT,
        0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    // --- Row 3: Virtual 7-Column Expandable Tree-ListView ---
    listview_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_LISTVIEW_TREE), hinst_, nullptr);
    ListView_SetExtendedListViewStyle(listview_,
        LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES | LVS_EX_LABELTIP);
    SetWindowTheme(listview_, L"Explorer", nullptr);

    struct ColSpec { const wchar_t* title; int width; };
    const ColSpec cols[7] = {
        {L"Name",   390},
        {L"Size",   125},
        {L"Inode",   90},
        {L"Type",   175},
        {L"Source", 130},
        {L"Status", 160},
        {L"Date",   145}
    };
    for (int i = 0; i < 7; ++i) {
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        col.pszText = const_cast<LPWSTR>(cols[i].title);
        col.cx = px(cols[i].width);
        col.iSubItem = i;
        ListView_InsertColumn(listview_, i, &col);
    }

    // --- Collapsible Tabbed Inspector (Preview Tab + 64-bit Hex View Tab) ---
    tab_inspector_ = CreateWindowExW(0, WC_TABCONTROLW, L"",
        WS_CHILD | WS_CLIPSIBLINGS,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_TAB_INSPECTOR), hinst_, nullptr);
    TCITEMW tci{};
    tci.mask = TCIF_TEXT;
    tci.pszText = const_cast<LPWSTR>(L"Preview (Image & Text)");
    TabCtrl_InsertItem(tab_inspector_, 0, &tci);
    tci.pszText = const_cast<LPWSTR>(L"64-bit Hex View");
    TabCtrl_InsertItem(tab_inspector_, 1, &tci);

    lbl_preview_info_ = CreateWindowExW(0, L"STATIC", L"Select a file in the tree to preview images, text, or metadata.",
        WS_CHILD | SS_CENTERIMAGE | SS_ENDELLIPSIS, 0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    canvas_preview_img_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"LastWritesPreviewCanvas", L"",
        WS_CHILD, 0, 0, 0, 0, hwnd_, nullptr, hinst_, this);

    edit_preview_text_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    lbl_hex_info_ = CreateWindowExW(0, L"STATIC", L"Select a file in the tree to view raw hex.",
        WS_CHILD | SS_CENTERIMAGE | SS_ENDELLIPSIS, 0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    btn_hex_start_ = CreateWindowExW(0, L"BUTTON", L"|<",
        WS_CHILD | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_HEX_START), hinst_, nullptr);
    btn_hex_prev_ = CreateWindowExW(0, L"BUTTON", L"< 4 KB",
        WS_CHILD | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_HEX_PREV), hinst_, nullptr);
    btn_hex_next_ = CreateWindowExW(0, L"BUTTON", L"4 KB >",
        WS_CHILD | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_HEX_NEXT), hinst_, nullptr);
    btn_hex_tail_ = CreateWindowExW(0, L"BUTTON", L">|",
        WS_CHILD | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_HEX_TAIL), hinst_, nullptr);

    edit_hex_goto_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | ES_AUTOHSCROLL, 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_EDIT_HEX_GOTO), hinst_, nullptr);
    SendMessageW(edit_hex_goto_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"Offset (0x...)"));
    SetWindowSubclass(edit_hex_goto_, HexEditSubclassProc, 1, reinterpret_cast<DWORD_PTR>(this));

    btn_hex_go_ = CreateWindowExW(0, L"BUTTON", L"Go",
        WS_CHILD | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_HEX_GO), hinst_, nullptr);

    edit_hex_dump_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
        0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    // --- Row 4 & 5: Details Strip, Status Label & Progress Bar ---
    lbl_details_ = CreateWindowExW(0, L"STATIC",
        L"Select a source drive or open an image via File \u2192 Open Disk Image, then click Scan.",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE | SS_PATHELLIPSIS,
        0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    lbl_status_ = CreateWindowExW(0, L"STATIC",
        L"Ready (strictly read-only low-level disk access).",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE | SS_ENDELLIPSIS,
        0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);

    progress_bar_ = CreateWindowExW(0, PROGRESS_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
        0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);
    SendMessageW(progress_bar_, PBM_SETRANGE32, 0, 1000);
    SendMessageW(progress_bar_, PBM_SETPOS, 0, 0);

    rebuild_fonts();
    update_header_sort_arrow();
    refresh_devices();
    update_controls_state();
}

void Win32AppWindow::layout_controls() {
    if (!hwnd_ || !listview_) return;
    RECT rc{};
    GetClientRect(hwnd_, &rc);
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int pad = px(8);
    int gap = px(6);
    int row_h = px(26);
    int y = pad;

    // Row 1: Source | Combo | [Refresh] | [Admin...] | [Options...] | [Scan/Stop] | [Recover...]
    int lbl_w = px(52);
    int btn_ref_w = px(72);
    int btn_elev_w = btn_elevate_ ? px(88) : 0;
    int btn_opt_w = px(78);
    int btn_scan_w = px(78);
    int btn_rec_w = px(92);

    int right_buttons_w = btn_ref_w + gap + (btn_elevate_ ? (btn_elev_w + gap) : 0) +
                          btn_opt_w + gap + btn_scan_w + gap + btn_rec_w;
    int combo_w = std::max(px(140), W - 2 * pad - lbl_w - gap - right_buttons_w - gap);

    int x = pad;
    MoveWindow(lbl_source_, x, y, lbl_w, row_h, TRUE);
    x += lbl_w + gap;
    MoveWindow(combo_device_, x, y + px(1), combo_w, px(340), TRUE);
    x += combo_w + gap;
    MoveWindow(btn_refresh_, x, y, btn_ref_w, row_h, TRUE);
    x += btn_ref_w + gap;
    if (btn_elevate_) {
        MoveWindow(btn_elevate_, x, y, btn_elev_w, row_h, TRUE);
        x += btn_elev_w + gap;
    }
    MoveWindow(btn_options_, x, y, btn_opt_w, row_h, TRUE);
    x += btn_opt_w + gap;
    MoveWindow(btn_scan_, x, y, btn_scan_w, row_h, TRUE);
    MoveWindow(btn_stop_, x, y, btn_scan_w, row_h, TRUE);
    x += btn_scan_w + gap;
    MoveWindow(btn_recover_, x, y, btn_rec_w, row_h, TRUE);

    y += row_h + gap;

    // Row 2: Search | Category | Filters & Tree | Inspector | Selection Count
    int cat_w = px(135);
    int flt_w = px(118);
    int insp_w = px(82);
    int sel_w = px(145);
    int search_w = std::max(px(140), W - 2 * pad - (cat_w + flt_w + insp_w + sel_w + 4 * gap));

    x = pad;
    MoveWindow(edit_search_, x, y + px(1), search_w, row_h - px(2), TRUE);
    x += search_w + gap;
    MoveWindow(combo_category_, x, y + px(1), cat_w, px(300), TRUE);
    x += cat_w + gap;
    MoveWindow(btn_filters_, x, y, flt_w, row_h, TRUE);
    x += flt_w + gap;
    MoveWindow(btn_inspector_, x, y, insp_w, row_h, TRUE);
    x += insp_w + gap;
    MoveWindow(lbl_selection_, x, y, W - pad - x, row_h, TRUE);

    y += row_h + gap;

    // Bottom rows: Details (px(20)) + Status/Progress (px(22))
    int details_h = px(20);
    int status_h = px(22);
    int bottom_total = details_h + px(4) + status_h + pad;
    int avail_h = std::max(px(120), H - y - bottom_total);

    if (!show_inspector_) {
        MoveWindow(listview_, pad, y, W - 2 * pad, avail_h, TRUE);
        ShowWindow(tab_inspector_, SW_HIDE);
        ShowWindow(lbl_preview_info_, SW_HIDE);
        ShowWindow(canvas_preview_img_, SW_HIDE);
        ShowWindow(edit_preview_text_, SW_HIDE);
        ShowWindow(lbl_hex_info_, SW_HIDE);
        ShowWindow(btn_hex_start_, SW_HIDE);
        ShowWindow(btn_hex_prev_, SW_HIDE);
        ShowWindow(btn_hex_next_, SW_HIDE);
        ShowWindow(btn_hex_tail_, SW_HIDE);
        ShowWindow(edit_hex_goto_, SW_HIDE);
        ShowWindow(btn_hex_go_, SW_HIDE);
        ShowWindow(edit_hex_dump_, SW_HIDE);
    } else {
        int split_gap = px(6);
        int insp_h = std::clamp(px(inspector_height_logical_), px(150), std::max(px(160), avail_h - px(120)));
        int tree_h = std::max(px(100), avail_h - insp_h - split_gap);

        MoveWindow(listview_, pad, y, W - 2 * pad, tree_h, TRUE);

        int iy = y + tree_h + split_gap;
        MoveWindow(tab_inspector_, pad, iy, W - 2 * pad, insp_h, TRUE);
        ShowWindow(tab_inspector_, SW_SHOW);

        RECT trc{0, 0, W - 2 * pad, insp_h};
        TabCtrl_AdjustRect(tab_inspector_, FALSE, &trc);
        int cx = pad + trc.left + px(4);
        int cy = iy + trc.top + px(4);
        int cw = std::max<int>(px(80), static_cast<int>(trc.right - trc.left) - px(8));
        int ch = std::max<int>(px(60), static_cast<int>(trc.bottom - trc.top) - px(8));

        int cur_tab = TabCtrl_GetCurSel(tab_inspector_);
        int hdr_h = px(24);

        if (cur_tab == 0) {
            // Preview Tab
            MoveWindow(lbl_preview_info_, cx, cy, cw, px(20), TRUE);
            MoveWindow(canvas_preview_img_, cx, cy + px(22), cw, std::max(px(40), ch - px(22)), TRUE);
            MoveWindow(edit_preview_text_, cx, cy + px(22), cw, std::max(px(40), ch - px(22)), TRUE);

            ShowWindow(lbl_preview_info_, SW_SHOW);
            // canvas_preview_img_ vs edit_preview_text_ visibility is managed by update_preview_view()
            ShowWindow(lbl_hex_info_, SW_HIDE);
            ShowWindow(btn_hex_start_, SW_HIDE);
            ShowWindow(btn_hex_prev_, SW_HIDE);
            ShowWindow(btn_hex_next_, SW_HIDE);
            ShowWindow(btn_hex_tail_, SW_HIDE);
            ShowWindow(edit_hex_goto_, SW_HIDE);
            ShowWindow(btn_hex_go_, SW_HIDE);
            ShowWindow(edit_hex_dump_, SW_HIDE);
        } else {
            // 64-bit Hex View Tab
            int b_small = px(34);
            int b_step = px(62);
            int e_goto = px(115);
            int b_go = px(40);
            int controls_w = b_small + gap + b_step + gap + b_step + gap + b_small + gap + e_goto + px(4) + b_go;
            int info_w = std::max(px(80), cw - controls_w - gap);

            int hx = cx;
            MoveWindow(lbl_hex_info_, hx, cy, info_w, hdr_h, TRUE);
            hx += info_w + gap;
            MoveWindow(btn_hex_start_, hx, cy, b_small, hdr_h, TRUE);
            hx += b_small + gap;
            MoveWindow(btn_hex_prev_, hx, cy, b_step, hdr_h, TRUE);
            hx += b_step + gap;
            MoveWindow(btn_hex_next_, hx, cy, b_step, hdr_h, TRUE);
            hx += b_step + gap;
            MoveWindow(btn_hex_tail_, hx, cy, b_small, hdr_h, TRUE);
            hx += b_small + gap;
            MoveWindow(edit_hex_goto_, hx, cy + px(1), e_goto, hdr_h - px(2), TRUE);
            hx += e_goto + px(4);
            MoveWindow(btn_hex_go_, hx, cy, b_go, hdr_h, TRUE);

            MoveWindow(edit_hex_dump_, cx, cy + hdr_h + px(4), cw, std::max(px(40), ch - hdr_h - px(4)), TRUE);

            ShowWindow(lbl_preview_info_, SW_HIDE);
            ShowWindow(canvas_preview_img_, SW_HIDE);
            ShowWindow(edit_preview_text_, SW_HIDE);

            ShowWindow(lbl_hex_info_, SW_SHOW);
            ShowWindow(btn_hex_start_, SW_SHOW);
            ShowWindow(btn_hex_prev_, SW_SHOW);
            ShowWindow(btn_hex_next_, SW_SHOW);
            ShowWindow(btn_hex_tail_, SW_SHOW);
            ShowWindow(edit_hex_goto_, SW_SHOW);
            ShowWindow(btn_hex_go_, SW_SHOW);
            ShowWindow(edit_hex_dump_, SW_SHOW);
        }
    }

    int dy = y + avail_h + px(4);
    MoveWindow(lbl_details_, pad, dy, W - 2 * pad, details_h, TRUE);

    int sy = dy + details_h + px(3);
    int prog_w = px(230);
    MoveWindow(lbl_status_, pad, sy, std::max(px(100), W - 2 * pad - prog_w - gap), status_h, TRUE);
    MoveWindow(progress_bar_, W - pad - prog_w, sy + px(2), prog_w, status_h - px(4), TRUE);
}

void Win32AppWindow::post_to_ui(std::function<void()> fn) {
    {
        std::lock_guard<std::mutex> lock(ui_queue_mutex_);
        ui_queue_.push_back(std::move(fn));
    }
    if (hwnd_) {
        PostMessageW(hwnd_, WM_APP_UI_TASK, 0, 0);
    }
}

void Win32AppWindow::drain_ui_queue() {
    std::vector<std::function<void()>> tasks;
    {
        std::lock_guard<std::mutex> lock(ui_queue_mutex_);
        tasks.swap(ui_queue_);
    }
    for (auto& fn : tasks) {
        if (fn) fn();
    }
}

LRESULT CALLBACK Win32AppWindow::MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    Win32AppWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<Win32AppWindow*>(cs->lpCreateParams);
        self->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<Win32AppWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) {
        return self->handle_message(msg, wParam, lParam);
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK Win32AppWindow::PreviewCanvasProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    Win32AppWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<Win32AppWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<Win32AppWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (msg == WM_ERASEBKGND) {
        return 1;
    }
    if (msg == WM_PAINT && self) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        self->paint_image_preview(hdc, rc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK Win32AppWindow::HexEditSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
                                                     UINT_PTR /*uIdSubclass*/, DWORD_PTR dwRefData) {
    if (msg == WM_KEYDOWN && wParam == VK_RETURN) {
        auto* self = reinterpret_cast<Win32AppWindow*>(dwRefData);
        if (self) self->on_hex_goto_entered();
        return 0;
    }
    if (msg == WM_CHAR && (wParam == L'\r' || wParam == L'\n')) {
        return 0; // Suppress system beep on Enter
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

LRESULT Win32AppWindow::handle_message(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            build_child_controls();
            layout_controls();
            return 0;

        case WM_SIZE:
            if (wParam != SIZE_MINIMIZED) {
                layout_controls();
            }
            return 0;

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = px(820);
            mmi->ptMinTrackSize.y = px(500);
            return 0;
        }

        case WM_DPICHANGED: {
            dpi_ = HIWORD(wParam);
            rebuild_fonts();
            auto* suggested = reinterpret_cast<RECT*>(lParam);
            SetWindowPos(hwnd_, nullptr,
                         suggested->left, suggested->top,
                         suggested->right - suggested->left,
                         suggested->bottom - suggested->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            layout_controls();
            return 0;
        }

        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            if (ctrl == edit_preview_text_ || ctrl == edit_hex_dump_) {
                SetBkColor(hdc, GetSysColor(COLOR_WINDOW));
                SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
                return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
            }
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
            return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_BTNFACE));
        }

        case WM_SETCURSOR: {
            if (show_inspector_ && reinterpret_cast<HWND>(wParam) == hwnd_ && LOWORD(lParam) == HTCLIENT) {
                POINT pt{};
                GetCursorPos(&pt);
                ScreenToClient(hwnd_, &pt);
                RECT lv_rc{}, tab_rc{};
                GetWindowRect(listview_, &lv_rc);
                GetWindowRect(tab_inspector_, &tab_rc);
                MapWindowPoints(HWND_DESKTOP, hwnd_, reinterpret_cast<LPPOINT>(&lv_rc), 2);
                MapWindowPoints(HWND_DESKTOP, hwnd_, reinterpret_cast<LPPOINT>(&tab_rc), 2);
                if (pt.y >= lv_rc.bottom && pt.y <= tab_rc.top) {
                    SetCursor(LoadCursorW(nullptr, IDC_SIZENS));
                    return TRUE;
                }
            }
            break;
        }

        case WM_LBUTTONDOWN: {
            if (show_inspector_) {
                int my = GET_Y_LPARAM(lParam);
                RECT lv_rc{}, tab_rc{};
                GetWindowRect(listview_, &lv_rc);
                GetWindowRect(tab_inspector_, &tab_rc);
                MapWindowPoints(HWND_DESKTOP, hwnd_, reinterpret_cast<LPPOINT>(&lv_rc), 2);
                MapWindowPoints(HWND_DESKTOP, hwnd_, reinterpret_cast<LPPOINT>(&tab_rc), 2);
                if (my >= lv_rc.bottom - px(2) && my <= tab_rc.top + px(2)) {
                    dragging_splitter_ = true;
                    POINT sp{};
                    GetCursorPos(&sp);
                    drag_start_y_ = sp.y;
                    drag_start_height_ = inspector_height_logical_;
                    SetCapture(hwnd_);
                    return 0;
                }
            }
            break;
        }

        case WM_MOUSEMOVE: {
            if (dragging_splitter_) {
                POINT sp{};
                GetCursorPos(&sp);
                int delta_logical = MulDiv(drag_start_y_ - sp.y, 96, static_cast<int>(dpi_));
                inspector_height_logical_ = std::clamp(drag_start_height_ + delta_logical, 150, 620);
                layout_controls();
                update_inspector_views();
                return 0;
            }
            break;
        }

        case WM_LBUTTONUP: {
            if (dragging_splitter_) {
                dragging_splitter_ = false;
                ReleaseCapture();
                return 0;
            }
            break;
        }

        case WM_TIMER:
            if (wParam == TIMER_LIVE_FLUSH) {
                flush_live_discovered_files();
                if (!busy_.load()) {
                    KillTimer(hwnd_, TIMER_LIVE_FLUSH);
                }
                return 0;
            }
            break;

        case WM_APP_UI_TASK:
            drain_ui_queue();
            return 0;

        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<NMHDR*>(lParam);
            if (hdr->hwndFrom == listview_) {
                return on_listview_notify(hdr);
            }
            if (hdr->hwndFrom == tab_inspector_ && hdr->code == TCN_SELCHANGE) {
                layout_controls();
                update_inspector_views();
                return 0;
            }
            break;
        }

        case WM_COMMAND: {
            WORD id = LOWORD(wParam);
            WORD code = HIWORD(wParam);

            if (id == IDC_EDIT_SEARCH && code == EN_CHANGE) {
                on_filter_changed();
                return 0;
            }
            if (id == IDC_COMBO_CATEGORY && code == CBN_SELCHANGE) {
                on_filter_changed();
                return 0;
            }

            switch (id) {
                case ID_MENU_OPEN_IMAGE:   on_open_image_clicked(); return 0;
                case ID_MENU_SAVE_SCAN:    on_save_scan_clicked(); return 0;
                case ID_MENU_LOAD_SCAN:    on_load_scan_clicked(); return 0;
                case ID_MENU_EXPORT_CSV:   on_export_csv_clicked(); return 0;
                case ID_MENU_CLONE_DRIVE:  on_clone_drive_clicked(); return 0;
                case ID_MENU_ELEVATE:
                case IDC_BTN_ELEVATE:      on_elevate_clicked(); return 0;
                case ID_MENU_EXIT:         SendMessageW(hwnd_, WM_CLOSE, 0, 0); return 0;

                case ID_OPT_FS_META:       opt_fs_meta_ = !opt_fs_meta_; sync_menu_checks(); return 0;
                case ID_OPT_EXT4_JOURNAL:  opt_ext4_journal_ = !opt_ext4_journal_; sync_menu_checks(); return 0;
                case ID_OPT_RAW_CARVE:     opt_raw_carve_ = !opt_raw_carve_; sync_menu_checks(); return 0;
                case ID_OPT_TEXT_NOEXT:    opt_text_noext_ = !opt_text_noext_; sync_menu_checks(); return 0;
                case ID_OPT_LIVE_FILES:    opt_live_files_ = !opt_live_files_; sync_menu_checks(); on_live_files_toggled(); return 0;
                case ID_OPT_BAD_SECTOR_TOL:opt_bad_sector_tol_ = !opt_bad_sector_tol_; sync_menu_checks(); return 0;
                case ID_OPT_DIALOG:
                case IDC_BTN_OPTIONS:      on_options_dialog_clicked(); return 0;

                case ID_VIEW_GOOD_ONLY:    flt_good_only_ = !flt_good_only_; sync_menu_checks(); on_filter_changed(); return 0;
                case ID_VIEW_LARGE_ONLY:   flt_large_only_ = !flt_large_only_; sync_menu_checks(); on_filter_changed(); return 0;
                case ID_VIEW_NOEXT_ONLY:   flt_noext_only_ = !flt_noext_only_; sync_menu_checks(); on_filter_changed(); return 0;
                case ID_VIEW_SELECT_ALL:   on_select_all(true); return 0;
                case ID_VIEW_CLEAR_SEL:    on_select_all(false); return 0;
                case ID_VIEW_EXPAND_ALL:   on_expand_all(true, 0); return 0;
                case ID_VIEW_COLLAPSE_ALL: on_expand_all(false, 0); return 0;
                case ID_VIEW_TOGGLE_INSPECTOR:
                    show_inspector_ = !show_inspector_;
                    SendMessageW(btn_inspector_, BM_SETCHECK, show_inspector_ ? BST_CHECKED : BST_UNCHECKED, 0);
                    on_inspector_toggle_changed();
                    return 0;

                case ID_HELP_ABOUT:        on_about_clicked(); return 0;

                case IDC_BTN_REFRESH:      refresh_devices(); return 0;
                case IDC_BTN_SCAN:         on_scan_clicked(); return 0;
                case IDC_BTN_STOP:         on_stop_clicked(); return 0;
                case IDC_BTN_RECOVER:      on_recover_clicked(); return 0;
                case IDC_BTN_FILTERS:      on_filters_popup_clicked(); return 0;
                case IDC_BTN_INSPECTOR:
                    show_inspector_ = (SendMessageW(btn_inspector_, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    on_inspector_toggle_changed();
                    return 0;

                case IDC_BTN_HEX_START:    on_hex_jump(0); return 0;
                case IDC_BTN_HEX_PREV:     on_hex_jump(hex_offset_ >= 4096 ? (hex_offset_ - 4096) : 0); return 0;
                case IDC_BTN_HEX_NEXT:     on_hex_jump(hex_offset_ + 4096); return 0;
                case IDC_BTN_HEX_TAIL:
                    if (active_file_) {
                        uint64_t sz = active_file_->size_bytes;
                        on_hex_jump(sz > 4096 ? ((sz - 4096) & ~15ULL) : 0);
                    }
                    return 0;
                case IDC_BTN_HEX_GO:       on_hex_goto_entered(); return 0;
            }

            if (id >= ID_OPT_SKIP_BASE && id <= ID_OPT_SKIP_BASE + 5) {
                opt_skip_idx_ = id - ID_OPT_SKIP_BASE;
                sync_menu_checks();
                return 0;
            }
            if (id >= ID_OPT_RETRY_BASE && id <= ID_OPT_RETRY_BASE + 5) {
                opt_retries_ = static_cast<uint32_t>(id - ID_OPT_RETRY_BASE);
                sync_menu_checks();
                return 0;
            }
            break;
        }

        case WM_CLOSE:
            if (busy_.load()) {
                int ans = MessageBoxW(hwnd_,
                    L"A scan, recovery, or drive clone operation is currently running.\n\n"
                    L"Are you sure you want to cancel the operation and quit Last Writes?",
                    L"Operation in Progress",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
                if (ans != IDYES) return 0;
                cancel_flag_.store(true);
            } else if (scan_result_ && !scan_result_->files.empty() && !results_saved_) {
                constexpr int ID_SAVE_AND_QUIT = 2001;
                constexpr int ID_QUIT_NOSAVE   = 2002;
                std::wstring body = to_wide(
                    "You have " + std::to_string(scan_result_->files.size()) +
                    " unsaved scan result(s) in memory.\n\n"
                    "If you quit now without saving, you will have to re-scan the drive to view "
                    "or recover these files later.");
                TASKDIALOG_BUTTON buttons[] = {
                    {ID_SAVE_AND_QUIT, L"Save Scan Results (.lwscan) && Quit"},
                    {ID_QUIT_NOSAVE,   L"Quit Without Saving"}
                };
                TASKDIALOGCONFIG tdc{};
                tdc.cbSize = sizeof(tdc);
                tdc.hwndParent = hwnd_;
                tdc.dwFlags = TDF_USE_COMMAND_LINKS | TDF_ALLOW_DIALOG_CANCELLATION;
                tdc.dwCommonButtons = TDCBF_CANCEL_BUTTON;
                tdc.pszWindowTitle = L"Quit Last Writes?";
                tdc.pszMainIcon = TD_WARNING_ICON;
                tdc.pszMainInstruction = L"Save your scan results before quitting?";
                tdc.pszContent = body.c_str();
                tdc.cButtons = ARRAYSIZE(buttons);
                tdc.pButtons = buttons;
                tdc.nDefaultButton = ID_SAVE_AND_QUIT;

                int clicked = IDCANCEL;
                HRESULT hr = TaskDialogIndirect(&tdc, &clicked, nullptr, nullptr);
                if (FAILED(hr)) {
                    int ans = MessageBoxW(hwnd_,
                        (body + L"\n\nQuit without saving?").c_str(),
                        L"Quit Last Writes?",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
                    clicked = (ans == IDYES) ? ID_QUIT_NOSAVE : IDCANCEL;
                }

                if (clicked == ID_SAVE_AND_QUIT) {
                    if (!on_save_scan_clicked()) return 0; // User cancelled save dialog -> stay open
                } else if (clicked != ID_QUIT_NOSAVE) {
                    return 0; // Cancel / stay open
                }
            }
            DestroyWindow(hwnd_);
            return 0;

        case WM_DESTROY:
            KillTimer(hwnd_, TIMER_LIVE_FLUSH);
            cancel_flag_.store(true);
            if (worker_.joinable()) {
                worker_.join();
            }
            if (device_worker_.joinable()) {
                device_worker_.join();
            }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd_, msg, wParam, lParam);
}

// --- Modal Scan Engine & Bad-Sector Slider Dialog ---
struct OptionsDlgState {
    Win32AppWindow* owner = nullptr;
    HWND chk_meta = nullptr;
    HWND chk_journal = nullptr;
    HWND chk_raw = nullptr;
    HWND chk_noext = nullptr;
    HWND chk_live = nullptr;
    HWND chk_tol = nullptr;
    HWND lbl_skip = nullptr;
    HWND track_skip = nullptr;
    HWND edit_retry = nullptr;
    HWND spin_retry = nullptr;
    bool accepted = false;
    bool closed = false;
    int skip_idx = 0;
    int retries = 1;
    bool meta = true, journal = true, raw = true, noext = true, live = false, tol = true;
};

LRESULT CALLBACK Win32AppWindow::OptionsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    OptionsDlgState* st = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<OptionsDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
    } else {
        st = reinterpret_cast<OptionsDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }

    if (msg == WM_HSCROLL && st && reinterpret_cast<HWND>(lParam) == st->track_skip) {
        int idx = std::clamp(static_cast<int>(SendMessageW(st->track_skip, TBM_GETPOS, 0, 0)), 0, 5);
        st->skip_idx = idx;
        std::string lbl = std::string("Skip size on read error: ") + kSkipLabels[idx];
        set_window_utf8(st->lbl_skip, lbl);
        return 0;
    }
    if (msg == WM_COMMAND && st) {
        WORD id = LOWORD(wParam);
        if (id == IDOK) {
            st->meta = SendMessageW(st->chk_meta, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->journal = SendMessageW(st->chk_journal, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->raw = SendMessageW(st->chk_raw, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->noext = SendMessageW(st->chk_noext, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->live = SendMessageW(st->chk_live, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->tol = SendMessageW(st->chk_tol, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->skip_idx = std::clamp(static_cast<int>(SendMessageW(st->track_skip, TBM_GETPOS, 0, 0)), 0, 5);
            st->retries = std::clamp(static_cast<int>(LOWORD(SendMessageW(st->spin_retry, UDM_GETPOS, 0, 0))), 0, 5);
            st->accepted = true;
            st->closed = true;
            return 0;
        }
        if (id == IDCANCEL) {
            st->closed = true;
            return 0;
        }
    }
    if (msg == WM_CLOSE && st) {
        st->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void Win32AppWindow::on_options_dialog_clicked() {
    if (busy_.load()) return;

    static constexpr const wchar_t* kOptClass = L"LastWritesOptionsDialog";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = OptionsWndProc;
    wc.hInstance = hinst_;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kOptClass;
    RegisterClassExW(&wc);

    OptionsDlgState st;
    st.owner = this;
    st.meta = opt_fs_meta_;
    st.journal = opt_ext4_journal_;
    st.raw = opt_raw_carve_;
    st.noext = opt_text_noext_;
    st.live = opt_live_files_;
    st.tol = opt_bad_sector_tol_;
    st.skip_idx = opt_skip_idx_;
    st.retries = static_cast<int>(opt_retries_);

    int dlg_w = px(440);
    int dlg_h = px(415);
    RECT prc{};
    GetWindowRect(hwnd_, &prc);
    int dx = prc.left + ((prc.right - prc.left) - dlg_w) / 2;
    int dy = prc.top + ((prc.bottom - prc.top) - dlg_h) / 2;

    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        kOptClass,
        L"Scan Engine & Bad-Sector Tolerance Options",
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        dx, dy, dlg_w, dlg_h,
        hwnd_, nullptr, hinst_, &st);
    if (!dlg) return;

    RECT crc{};
    GetClientRect(dlg, &crc);
    int cw = crc.right - crc.left;
    int pad = px(14);
    int y = pad;

    HWND group_scan = CreateWindowExW(0, L"BUTTON", L"Scan Engine",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX, pad, y, cw - 2 * pad, px(155), dlg, nullptr, hinst_, nullptr);
    y += px(22);

    auto make_chk = [&](const wchar_t* text, bool val) {
        HWND h = CreateWindowExW(0, L"BUTTON", text,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            pad + px(12), y, cw - 2 * pad - px(24), px(22), dlg, nullptr, hinst_, nullptr);
        SendMessageW(h, BM_SETCHECK, val ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(ui_font_), TRUE);
        y += px(25);
        return h;
    };

    st.chk_meta    = make_chk(L"Filesystem Metadata (ext4 / NTFS / exFAT / FAT32)", st.meta);
    st.chk_journal = make_chk(L"Deep Ext4 JBD2 Journal & Ghost Extents", st.journal);
    st.chk_raw     = make_chk(L"Raw File Carving (any size, bytes to TB)", st.raw);
    st.chk_noext   = make_chk(L"Detect extensionless text, scripts & binaries", st.noext);
    st.chk_live    = make_chk(L"Also list existing (non-deleted) files", st.live);

    y += px(14);
    HWND group_tol = CreateWindowExW(0, L"BUTTON", L"Bad-Sector Error Tolerance",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX, pad, y, cw - 2 * pad, px(148), dlg, nullptr, hinst_, nullptr);
    y += px(22);

    st.chk_tol = make_chk(L"Skip unreadable sectors & salvage partial files", st.tol);

    std::string skip_txt = std::string("Skip size on read error: ") + kSkipLabels[std::clamp(st.skip_idx, 0, 5)];
    st.lbl_skip = CreateWindowExW(0, L"STATIC", to_wide(skip_txt).c_str(),
        WS_CHILD | WS_VISIBLE, pad + px(12), y, cw - 2 * pad - px(24), px(20), dlg, nullptr, hinst_, nullptr);
    y += px(22);

    st.track_skip = CreateWindowExW(0, TRACKBAR_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | TBS_AUTOTICKS,
        pad + px(8), y, cw - 2 * pad - px(16), px(30), dlg, nullptr, hinst_, nullptr);
    SendMessageW(st.track_skip, TBM_SETRANGE, TRUE, MAKELPARAM(0, 5));
    SendMessageW(st.track_skip, TBM_SETPOS, TRUE, st.skip_idx);
    y += px(36);

    HWND lbl_ret = CreateWindowExW(0, L"STATIC", L"Retries per bad region:",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, pad + px(12), y, px(155), px(24), dlg, nullptr, hinst_, nullptr);
    st.edit_retry = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER | ES_RIGHT,
        pad + px(170), y, px(64), px(24), dlg, nullptr, hinst_, nullptr);
    st.spin_retry = CreateWindowExW(0, UPDOWN_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT | UDS_ALIGNRIGHT | UDS_ARROWKEYS,
        0, 0, 0, 0, dlg, nullptr, hinst_, nullptr);
    SendMessageW(st.spin_retry, UDM_SETBUDDY, reinterpret_cast<WPARAM>(st.edit_retry), 0);
    SendMessageW(st.spin_retry, UDM_SETRANGE, 0, MAKELPARAM(5, 0));
    SendMessageW(st.spin_retry, UDM_SETPOS, 0, st.retries);

    int btn_y = crc.bottom - pad - px(28);
    HWND btn_ok = CreateWindowExW(0, L"BUTTON", L"OK",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        cw - pad - px(176), btn_y, px(84), px(28), dlg, reinterpret_cast<HMENU>(IDOK), hinst_, nullptr);
    HWND btn_cancel = CreateWindowExW(0, L"BUTTON", L"Cancel",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        cw - pad - px(84), btn_y, px(84), px(28), dlg, reinterpret_cast<HMENU>(IDCANCEL), hinst_, nullptr);

    for (HWND h : {group_scan, group_tol, st.lbl_skip, lbl_ret, st.edit_retry, btn_ok, btn_cancel}) {
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(ui_font_), TRUE);
    }

    EnableWindow(hwnd_, FALSE);
    ShowWindow(dlg, SW_SHOW);

    MSG msg{};
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    EnableWindow(hwnd_, TRUE);
    SetForegroundWindow(hwnd_);
    DestroyWindow(dlg);

    if (st.accepted) {
        bool live_changed = (opt_live_files_ != st.live);
        opt_fs_meta_ = st.meta;
        opt_ext4_journal_ = st.journal;
        opt_raw_carve_ = st.raw;
        opt_text_noext_ = st.noext;
        opt_live_files_ = st.live;
        opt_bad_sector_tol_ = st.tol;
        opt_skip_idx_ = st.skip_idx;
        opt_retries_ = static_cast<uint32_t>(st.retries);
        sync_menu_checks();
        if (live_changed) {
            on_live_files_toggled();
        }
    }
}

void Win32AppWindow::on_live_files_toggled() {
    if (!scan_result_) return;
    if (!opt_live_files_ || scan_result_->live_files_loaded) {
        // Instant 0 ms toggle once existing files have been loaded (or when hiding them)
        on_filter_changed();
        return;
    }
    if (busy_.load()) return;

    if (!scan_result_->source_device || !scan_result_->source_device->is_open()) {
        show_message_box("Source Device Not Open",
                         "Cannot load existing files because the source drive '" +
                         scan_result_->source_path + "' is not currently open.",
                         MB_ICONWARNING);
        opt_live_files_ = false;
        sync_menu_checks();
        return;
    }

    ReadToleranceOptions tol = current_tolerance_options();
    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);

    // Seed the live incremental tree with already-discovered items (preserving expanded folders)
    // so newly discovered existing files populate and count on the fly without wiping the view.
    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        pending_live_files_.clear();
    }
    live_discovered_files_ = scan_result_->files;
    rebuild_live_tree_filtered();
    update_controls_state();

    auto scan_ref = scan_result_;
    SendMessageW(progress_bar_, PBM_SETPOS, 0, 0);
    set_window_utf8(lbl_status_, "Loading existing (non-deleted) files (metadata-only pass)...");
    SetTimer(hwnd_, TIMER_LIVE_FLUSH, 100, nullptr);

    worker_ = std::thread([this, scan_ref, tol]() {
        auto last_ui_tick = std::chrono::steady_clock::now();
        auto cb = [&](const ScanProgress& p) {
            auto now = std::chrono::steady_clock::now();
            if (p.fraction < 1.0 &&
                std::chrono::duration_cast<std::chrono::milliseconds>(now - last_ui_tick).count() < 80) {
                return;
            }
            last_ui_tick = now;
            ScanProgress copy = p;
            post_to_ui([this, copy]() {
                double frac = std::clamp(copy.fraction, 0.0, 1.0);
                SendMessageW(progress_bar_, PBM_SETPOS, static_cast<int>(frac * 1000.0), 0);
                int pct = static_cast<int>(std::lround(frac * 100.0));
                std::string msg = copy.phase + "  (" + std::to_string(copy.files_found) +
                                  " found \xE2\x80\xA2 " + std::to_string(pct) + "%)";
                set_window_utf8(lbl_status_, msg);
            });
        };

        auto file_cb = [&](const RecoveredFile& f) {
            std::lock_guard<std::mutex> lock(live_mutex_);
            pending_live_files_.push_back(f);
        };

        size_t added = RecoveryEngine::load_existing_files(*scan_ref, tol, cb, cancel_flag_, file_cb);

        post_to_ui([this, scan_ref, added]() {
            KillTimer(hwnd_, TIMER_LIVE_FLUSH);
            live_dir_items_.clear();
            live_discovered_files_.clear();
            {
                std::lock_guard<std::mutex> lock(live_mutex_);
                pending_live_files_.clear();
            }

            busy_.store(false);
            if (added > 0) results_saved_ = false;
            populate_tree_from_scan();
            update_controls_state();
            SendMessageW(progress_bar_, PBM_SETPOS, 1000, 0);
            if (cancel_flag_.load()) {
                set_window_utf8(lbl_status_, "Loading existing files cancelled (" + std::to_string(added) + " loaded).");
            } else {
                set_window_utf8(lbl_status_, "Loaded " + std::to_string(added) +
                                             " existing file(s) — total " +
                                             std::to_string(scan_ref->files.size()) + " item(s).");
            }
        });
    });
}

void Win32AppWindow::on_filters_popup_clicked() {
    sync_menu_checks();
    RECT brc{};
    GetWindowRect(btn_filters_, &brc);
    TrackPopupMenu(view_menu_, TPM_LEFTALIGN | TPM_TOPALIGN, brc.left, brc.bottom, 0, hwnd_, nullptr);
}

void Win32AppWindow::on_elevate_clicked() {
    wchar_t exe_path[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_path, MAX_PATH) == 0) return;

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exe_path;
    sei.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) {
        SendMessageW(hwnd_, WM_CLOSE, 0, 0);
    }
}

void Win32AppWindow::refresh_devices() {
    if (refreshing_devices_.exchange(true)) return;

    if (SendMessageW(combo_device_, CB_GETCOUNT, 0, 0) == 0) {
        SendMessageW(combo_device_, CB_ADDSTRING, 0,
                     reinterpret_cast<LPARAM>(L"Detecting drives & partitions..."));
        SendMessageW(combo_device_, CB_SETCURSEL, 0, 0);
    }
    EnableWindow(btn_refresh_, FALSE);

    if (device_worker_.joinable()) {
        device_worker_.join();
    }
    device_worker_ = std::thread([this]() {
        auto found = enumerate_block_devices();
        post_to_ui([this, found = std::move(found)]() mutable {
            devices_ = std::move(found);
            SendMessageW(combo_device_, CB_RESETCONTENT, 0, 0);

            if (!custom_image_path_.empty()) {
                std::wstring entry = to_wide("[Image] " + custom_image_path_);
                SendMessageW(combo_device_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(entry.c_str()));
            }
            for (const auto& d : devices_) {
                std::wstring lbl = to_wide(d.display_label());
                SendMessageW(combo_device_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(lbl.c_str()));
            }
            if (SendMessageW(combo_device_, CB_GETCOUNT, 0, 0) == 0) {
                SendMessageW(combo_device_, CB_ADDSTRING, 0,
                             reinterpret_cast<LPARAM>(L"No drives found \u2014 use File \u2192 Open Disk Image..."));
            }
            SendMessageW(combo_device_, CB_SETCURSEL, 0, 0);
            refreshing_devices_.store(false);
            EnableWindow(btn_refresh_, !busy_.load());
        });
    });
}

void Win32AppWindow::set_custom_image_path(const std::string& path) {
    custom_image_path_ = path;
    SendMessageW(combo_device_, CB_RESETCONTENT, 0, 0);
    if (!custom_image_path_.empty()) {
        std::wstring entry = to_wide("[Image] " + custom_image_path_);
        SendMessageW(combo_device_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(entry.c_str()));
    }
    for (const auto& d : devices_) {
        std::wstring lbl = to_wide(d.display_label());
        SendMessageW(combo_device_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(lbl.c_str()));
    }
    SendMessageW(combo_device_, CB_SETCURSEL, 0, 0);
}

std::string Win32AppWindow::selected_source_path() const {
    LRESULT sel = SendMessageW(combo_device_, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR || sel < 0) return {};
    size_t idx = static_cast<size_t>(sel);
    if (!custom_image_path_.empty()) {
        if (idx == 0) return custom_image_path_;
        if (idx - 1 < devices_.size()) return devices_[idx - 1].path;
    } else if (idx < devices_.size()) {
        return devices_[idx].path;
    }
    return {};
}

ReadToleranceOptions Win32AppWindow::current_tolerance_options() const {
    ReadToleranceOptions opts;
    opts.enabled = opt_bad_sector_tol_;
    opts.skip_size_bytes = kSkipSizes[std::clamp(opt_skip_idx_, 0, 5)];
    opts.retries = opt_retries_;
    return opts;
}

WinActiveFilters Win32AppWindow::current_filters() const {
    WinActiveFilters flt;
    flt.query_lower = to_lower_ascii(get_window_utf8(edit_search_));
    LRESULT cat = SendMessageW(combo_category_, CB_GETCURSEL, 0, 0);
    flt.category_index = (cat != CB_ERR && cat >= 0) ? static_cast<int>(cat) : 0;
    flt.good_only = flt_good_only_;
    flt.large_only = flt_large_only_;
    flt.extensionless_only = flt_noext_only_;
    flt.show_existing = opt_live_files_;
    return flt;
}

// --- Modern Windows Explorer COM File & Folder Dialogs ---
std::string Win32AppWindow::pick_open_file(const wchar_t* title,
                                           const wchar_t* filter_name,
                                           const wchar_t* filter_spec) {
    IFileOpenDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) return {};

    dlg->SetTitle(title);
    COMDLG_FILTERSPEC specs[2] = {
        {filter_name, filter_spec},
        {L"All Files (*.*)", L"*.*"}
    };
    dlg->SetFileTypes(2, specs);

    std::string result;
    if (SUCCEEDED(dlg->Show(hwnd_))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR pszPath = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                result = to_utf8(pszPath);
                CoTaskMemFree(pszPath);
            }
            item->Release();
        }
    }
    dlg->Release();
    return result;
}

std::string Win32AppWindow::pick_save_file(const wchar_t* title,
                                           const wchar_t* default_name,
                                           const wchar_t* filter_name,
                                           const wchar_t* filter_spec,
                                           const wchar_t* default_ext) {
    IFileSaveDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) return {};

    dlg->SetTitle(title);
    if (default_name) dlg->SetFileName(default_name);
    if (default_ext) dlg->SetDefaultExtension(default_ext);
    COMDLG_FILTERSPEC specs[2] = {
        {filter_name, filter_spec},
        {L"All Files (*.*)", L"*.*"}
    };
    dlg->SetFileTypes(2, specs);

    std::string result;
    if (SUCCEEDED(dlg->Show(hwnd_))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR pszPath = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                result = to_utf8(pszPath);
                CoTaskMemFree(pszPath);
            }
            item->Release();
        }
    }
    dlg->Release();
    return result;
}

std::string Win32AppWindow::pick_folder(const wchar_t* title) {
    IFileOpenDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) return {};

    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    dlg->SetTitle(title);

    std::string result;
    if (SUCCEEDED(dlg->Show(hwnd_))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR pszPath = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                result = to_utf8(pszPath);
                CoTaskMemFree(pszPath);
            }
            item->Release();
        }
    }
    dlg->Release();
    return result;
}

void Win32AppWindow::show_message_box(const std::string& title, const std::string& detail, UINT icon_flags) {
    std::wstring wt = to_wide(title);
    std::wstring wd = to_wide(detail);
    MessageBoxW(hwnd_, wd.c_str(), wt.c_str(), MB_OK | icon_flags);
}

void Win32AppWindow::on_open_image_clicked() {
    if (busy_.load()) return;
    std::string p = pick_open_file(L"Open Disk or Partition Image",
                                   L"Disk Images (*.img;*.dd;*.raw;*.iso;*.bin)",
                                   L"*.img;*.dd;*.raw;*.iso;*.bin");
    if (!p.empty()) {
        set_custom_image_path(p);
    }
}

// --- Primary Scan, Live Tree Propagation, Clone, Session Save/Load, CSV & Recovery ---
void Win32AppWindow::on_scan_clicked() {
    if (busy_.load()) return;

    std::string target_path = selected_source_path();
    if (target_path.empty()) {
        show_message_box("No Source Selected",
                         "Select a drive/partition or use File -> Open Disk Image first.",
                         MB_ICONWARNING);
        return;
    }

    std::string open_err;
    auto dev = BlockDevice::open(target_path, open_err);
    if (!dev) {
        if (!is_running_as_admin() && open_err.find("Access denied") != std::string::npos) {
            int ans = MessageBoxW(hwnd_,
                to_wide(open_err + "\n\nWould you like to restart Last Writes as Administrator now?").c_str(),
                L"Administrator Privileges Required",
                MB_YESNO | MB_ICONWARNING);
            if (ans == IDYES) {
                on_elevate_clicked();
            }
        } else {
            show_message_box("Cannot Open Source Device", open_err, MB_ICONERROR);
        }
        return;
    }

    ScanOptions opts;
    opts.scan_ext4_metadata = opt_fs_meta_;
    opts.scan_ext4_journal = opt_ext4_journal_;
    opts.scan_raw_carve = opt_raw_carve_;
    opts.detect_text_without_ext = opt_text_noext_;
    opts.include_live_files = opt_live_files_;
    opts.read_tolerance = current_tolerance_options();

    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);

    root_item_ = std::make_unique<WinTreeItem>();
    visible_rows_.clear();
    ListView_SetItemCountEx(listview_, 0, 0);
    live_dir_items_.clear();
    live_discovered_files_.clear();
    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        pending_live_files_.clear();
    }
    active_file_.reset();
    update_inspector_views();
    update_controls_state();

    SendMessageW(progress_bar_, PBM_SETPOS, 0, 0);
    set_window_utf8(lbl_status_, "Scanning " + target_path + "...");
    SetTimer(hwnd_, TIMER_LIVE_FLUSH, 100, nullptr);

    worker_ = std::thread([this, dev, opts, target_path]() {
        auto last_ui_tick = std::chrono::steady_clock::now();

        auto progress_cb = [&](const ScanProgress& p) {
            auto now = std::chrono::steady_clock::now();
            if (p.fraction < 1.0 &&
                std::chrono::duration_cast<std::chrono::milliseconds>(now - last_ui_tick).count() < 80) {
                return;
            }
            last_ui_tick = now;
            ScanProgress copy = p;
            post_to_ui([this, copy]() {
                int pos = static_cast<int>(std::clamp(copy.fraction, 0.0, 1.0) * 1000.0);
                SendMessageW(progress_bar_, PBM_SETPOS, pos, 0);
                std::string msg = copy.phase + "  (" + format_bytes(copy.bytes_scanned) +
                                  " / " + format_bytes(copy.total_bytes) +
                                  " \xE2\x80\xA2 " + std::to_string(copy.files_found) + " found";
                if (copy.bad_regions_skipped > 0) {
                    msg += " \xE2\x80\xA2 " + std::to_string(copy.bad_regions_skipped) + " bad skipped";
                }
                msg += ")";
                set_window_utf8(lbl_status_, msg);
            });
        };

        auto file_cb = [&](const RecoveredFile& f) {
            std::lock_guard<std::mutex> lock(live_mutex_);
            pending_live_files_.push_back(f);
        };

        auto result = std::make_shared<ScanResult>(
            RecoveryEngine::scan(dev, opts, progress_cb, cancel_flag_, file_cb));

        post_to_ui([this, result, target_path]() {
            KillTimer(hwnd_, TIMER_LIVE_FLUSH);
            live_dir_items_.clear();
            live_discovered_files_.clear();
            {
                std::lock_guard<std::mutex> lock(live_mutex_);
                pending_live_files_.clear();
            }

            scan_result_ = result;
            results_saved_ = false;
            busy_.store(false);
            populate_tree_from_scan();
            update_controls_state();

            std::string summary = result->cancelled ? "Scan cancelled \xE2\x80\x94 " : "Scan complete \xE2\x80\x94 ";
            summary += std::to_string(result->files.size()) + " item(s) found on " + target_path;
            if (result->ext4_detected) {
                summary += " [ext4, block " + std::to_string(result->primary_superblock.block_size) + " B";
                if (result->journal_transactions > 0) {
                    summary += ", " + std::to_string(result->journal_transactions) + " journal txns";
                }
                summary += "]";
            } else if (!result->detected_fs_type.empty()) {
                summary += " [" + result->detected_fs_type + ", cluster " +
                           format_bytes(result->detected_block_size) + "]";
            } else {
                summary += " [raw scan]";
            }
            set_window_utf8(lbl_status_, summary);
            SendMessageW(progress_bar_, PBM_SETPOS, 1000, 0);
        });
    });
}

void Win32AppWindow::on_stop_clicked() {
    cancel_flag_.store(true);
    set_window_utf8(lbl_status_, "Cancelling operation...");
}

void Win32AppWindow::insert_live_file_into_tree(const RecoveredFile& f) {
    auto parts = split_path_components(f.full_path);
    if (parts.empty()) return;

    WinTreeItem* parent = root_item_.get();
    std::string cur_path;

    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        cur_path += "/" + parts[i];
        auto it = live_dir_items_.find(cur_path);
        if (it == live_dir_items_.end()) {
            auto dir_node = std::make_shared<TreeNode>();
            dir_node->name = parts[i];
            dir_node->full_path = cur_path;
            dir_node->is_directory = true;
            dir_node->file_count = 1;
            dir_node->total_size = f.size_bytes;

            auto item = std::make_unique<WinTreeItem>();
            item->node = dir_node;
            item->parent = parent;
            item->depth = parent == root_item_.get() ? 0 : (parent->depth + 1);
            WinTreeItem* raw_ptr = item.get();

            auto pos = std::lower_bound(
                parent->children.begin(), parent->children.end(), item,
                [this](const std::unique_ptr<WinTreeItem>& a, const std::unique_ptr<WinTreeItem>& b) {
                    return compare_win_tree_items(a, b, sort_state_);
                });
            parent->children.insert(pos, std::move(item));
            live_dir_items_[cur_path] = raw_ptr;
            parent = raw_ptr;
        } else {
            parent = it->second;
            if (parent->node) {
                parent->node->file_count += 1;
                parent->node->total_size += f.size_bytes;
            }
        }
    }

    auto file_node = std::make_shared<TreeNode>();
    file_node->name = parts.back();
    file_node->full_path = cur_path + "/" + parts.back();
    file_node->is_directory = false;
    file_node->file_count = 1;
    file_node->total_size = f.size_bytes;
    file_node->file = std::make_shared<RecoveredFile>(f);

    auto fitem = std::make_unique<WinTreeItem>();
    fitem->node = file_node;
    fitem->parent = parent;
    fitem->depth = parent == root_item_.get() ? 0 : (parent->depth + 1);

    auto pos = std::lower_bound(
        parent->children.begin(), parent->children.end(), fitem,
        [this](const std::unique_ptr<WinTreeItem>& a, const std::unique_ptr<WinTreeItem>& b) {
            return compare_win_tree_items(a, b, sort_state_);
        });
    parent->children.insert(pos, std::move(fitem));
}

void Win32AppWindow::flush_live_discovered_files() {
    std::vector<RecoveredFile> batch;
    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        if (pending_live_files_.empty()) return;
        constexpr size_t kMaxPerTick = 2000;
        size_t take = std::min(kMaxPerTick, pending_live_files_.size());
        batch.reserve(take);
        for (size_t i = 0; i < take; ++i) {
            batch.push_back(std::move(pending_live_files_.front()));
            pending_live_files_.pop_front();
        }
    }

    WinActiveFilters flt = current_filters();
    bool inserted_any = false;
    auto start_t = std::chrono::steady_clock::now();
    size_t consumed = 0;
    for (auto& f : batch) {
        if (file_matches_filters(f, flt)) {
            insert_live_file_into_tree(f);
            inserted_any = true;
        }
        live_discovered_files_.push_back(std::move(f));
        ++consumed;
        if ((consumed & 255u) == 0 && consumed < batch.size()) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start_t).count();
            if (elapsed >= 25) break;
        }
    }

    // Put any unconsumed remainder back at the front for the next tick so UI stays responsive
    if (consumed < batch.size()) {
        std::lock_guard<std::mutex> lock(live_mutex_);
        for (size_t i = batch.size(); i > consumed; --i) {
            pending_live_files_.push_front(std::move(batch[i - 1]));
        }
    }

    if (inserted_any) {
        if (sort_state_.column == WinSortColumn::Size) {
            sort_item_children_recursive(root_item_.get());
        }
        if (flt.query_lower.size() >= 2) {
            on_expand_all(true, 150);
        } else {
            rebuild_visible_rows(true);
        }
        update_selection_summary();
    }
}

void Win32AppWindow::rebuild_live_tree_filtered() {
    std::unordered_set<std::string> prev_expanded;
    for (const WinTreeItem* row : visible_rows_) {
        if (row && row->expanded && row->node && row->node->is_directory) {
            prev_expanded.insert(row->node->full_path);
        }
    }

    root_item_ = std::make_unique<WinTreeItem>();
    live_dir_items_.clear();
    WinActiveFilters flt = current_filters();
    for (const auto& f : live_discovered_files_) {
        if (file_matches_filters(f, flt)) {
            insert_live_file_into_tree(f);
        }
    }
    if (!prev_expanded.empty()) {
        for (const auto& path : prev_expanded) {
            auto it = live_dir_items_.find(path);
            if (it != live_dir_items_.end()) {
                it->second->expanded = true;
            }
        }
    }
    if (sort_state_.column == WinSortColumn::Size) {
        sort_item_children_recursive(root_item_.get());
    }
    if (flt.query_lower.size() >= 2) {
        on_expand_all(true, 150);
    } else {
        rebuild_visible_rows(false);
    }
    update_selection_summary();
}

void Win32AppWindow::on_clone_drive_clicked() {
    if (busy_.load()) return;
    std::string src = selected_source_path();
    if (src.empty()) {
        show_message_box("No Source Selected",
                         "Select the source drive or partition you want to clone first.",
                         MB_ICONWARNING);
        return;
    }

    std::string dest = pick_save_file(L"Clone Drive to Raw Image (.img)",
                                      L"disk_clone.img",
                                      L"Raw Disk Image (*.img)",
                                      L"*.img",
                                      L"img");
    if (dest.empty()) return;

    std::string parent_dir = path_to_utf8(utf8_path(dest).parent_path());
    if (!parent_dir.empty() && is_same_underlying_device(src, parent_dir)) {
        show_message_box("Unsafe Clone Destination Blocked",
                         "Cannot clone '" + src + "' onto a folder located on the SAME drive/partition!\n\n"
                         "Choose a destination on a different drive with enough free space.",
                         MB_ICONERROR);
        return;
    }
    start_clone_to(src, dest);
}

void Win32AppWindow::start_clone_to(const std::string& source_path, const std::string& dest_img) {
    std::string open_err;
    auto dev = BlockDevice::open(source_path, open_err);
    if (!dev) {
        show_message_box("Cannot Open Source Device", open_err, MB_ICONERROR);
        return;
    }

    ReadToleranceOptions tol = current_tolerance_options();
    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);
    update_controls_state();

    SendMessageW(progress_bar_, PBM_SETPOS, 0, 0);
    set_window_utf8(lbl_status_, "Cloning " + source_path + " \xE2\x86\x92 " + dest_img + "...");

    worker_ = std::thread([this, dev, dest_img, tol]() {
        auto last_ui_tick = std::chrono::steady_clock::now();

        auto cb = [&](const CloneProgress& cp) {
            auto now = std::chrono::steady_clock::now();
            if (cp.fraction < 1.0 &&
                std::chrono::duration_cast<std::chrono::milliseconds>(now - last_ui_tick).count() < 100) {
                return;
            }
            last_ui_tick = now;
            CloneProgress copy = cp;
            post_to_ui([this, copy]() {
                SendMessageW(progress_bar_, PBM_SETPOS,
                             static_cast<int>(std::clamp(copy.fraction, 0.0, 1.0) * 1000.0), 0);
                char spd[32];
                std::snprintf(spd, sizeof(spd), "%.1f MB/s", copy.speed_mb_s);
                std::string msg = "Cloning: " + format_bytes(copy.bytes_cloned) + " / " +
                                  format_bytes(copy.total_bytes) + " (" + spd + ")";
                if (copy.bad_regions_skipped > 0) {
                    msg += " \xE2\x80\xA2 Bad regions skipped: " + std::to_string(copy.bad_regions_skipped) +
                           " (" + format_bytes(copy.unreadable_bytes) + " zero-filled)";
                }
                set_window_utf8(lbl_status_, msg);
            });
        };

        CloneSummary sum = RecoveryEngine::clone_device_to_image(dev, dest_img, tol, cb, cancel_flag_);

        post_to_ui([this, sum, dest_img]() {
            busy_.store(false);
            update_controls_state();
            SendMessageW(progress_bar_, PBM_SETPOS, 1000, 0);

            if (!sum.error_message.empty()) {
                show_message_box("Drive Clone Failed", sum.error_message, MB_ICONERROR);
                set_window_utf8(lbl_status_, "Drive clone failed.");
                return;
            }

            std::string body = "Destination image: " + dest_img + "\n\n" +
                               "Total written: " + format_bytes(sum.bytes_written) + "\n" +
                               "Bad regions skipped: " + std::to_string(sum.bad_regions_skipped) +
                               " (" + format_bytes(sum.unreadable_bytes) + " zero-filled)\n\n" +
                               "You can now select this image via File -> Open Disk Image to scan safely offline.";
            set_window_utf8(lbl_status_, "Clone finished: " + format_bytes(sum.bytes_written) + " -> " + dest_img);
            show_message_box(sum.cancelled ? "Drive Clone Cancelled" : "Drive Clone Complete", body);
        });
    });
}

void Win32AppWindow::on_export_csv_clicked() {
    if (busy_.load() || !scan_result_) return;
    std::string out_path = pick_save_file(L"Export File List Report (CSV)",
                                          L"recovery_report.csv",
                                          L"CSV Spreadsheet (*.csv)",
                                          L"*.csv",
                                          L"csv");
    if (out_path.empty()) return;

    std::string csv_err;
    if (RecoveryEngine::export_scan_report_csv(*scan_result_, out_path, csv_err)) {
        set_window_utf8(lbl_status_, "Exported CSV report to " + out_path);
    } else {
        show_message_box("CSV Export Failed", csv_err, MB_ICONERROR);
    }
}

bool Win32AppWindow::on_save_scan_clicked() {
    if (busy_.load() || !scan_result_) return false;
    std::string out_path = pick_save_file(L"Save Scan Results",
                                          L"scan_results.lwscan",
                                          L"Last Writes Scan Session (*.lwscan)",
                                          L"*.lwscan",
                                          L"lwscan");
    if (out_path.empty()) return false;

    std::string save_err;
    if (save_scan_session(*scan_result_, out_path, save_err)) {
        results_saved_ = true;
        set_window_utf8(lbl_status_, "Saved " + std::to_string(scan_result_->files.size()) +
                                     " scan results to " + out_path);
        return true;
    } else {
        show_message_box("Failed to Save Scan Results", save_err, MB_ICONERROR);
        return false;
    }
}

void Win32AppWindow::on_load_scan_clicked() {
    if (busy_.load()) return;
    std::string in_path = pick_open_file(L"Load Saved Scan Results (.lwscan)",
                                         L"Last Writes Scan Sessions (*.lwscan;*.oerscan)",
                                         L"*.lwscan;*.oerscan");
    if (in_path.empty()) return;

    std::string load_err, warn_msg;
    auto loaded = load_scan_session(in_path, load_err, warn_msg);
    if (!loaded) {
        show_message_box("Failed to Load Scan Results", load_err, MB_ICONERROR);
        return;
    }

    scan_result_ = loaded;
    results_saved_ = true;
    populate_tree_from_scan();
    update_controls_state();
    SendMessageW(progress_bar_, PBM_SETPOS, 1000, 0);
    set_window_utf8(lbl_status_, "Loaded " + std::to_string(loaded->files.size()) +
                                 " item(s) from " + in_path + " (source: " + loaded->source_path + ")");
    if (!warn_msg.empty()) {
        show_message_box("Scan Results Loaded (Device Warning)", warn_msg, MB_ICONWARNING);
    }
}

void Win32AppWindow::on_recover_clicked() {
    if (busy_.load() || !scan_result_) return;
    auto selected = collect_checked_files();
    if (selected.empty()) {
        show_message_box("No Files Selected",
                         "Check one or more files or folders in the tree before clicking Recover.",
                         MB_ICONWARNING);
        return;
    }

    if (!scan_result_->source_device || !scan_result_->source_device->is_open()) {
        show_message_box("Source Device Not Open",
                         "The source drive '" + scan_result_->source_path +
                         "' is not currently open. Run as Administrator or reconnect the drive.",
                         MB_ICONERROR);
        return;
    }

    while (true) {
        std::string dest = pick_folder(L"Choose Destination Folder for Recovered Files");
        if (dest.empty()) return;

        if (!is_same_underlying_device(scan_result_->source_device->path(), dest)) {
            start_recovery_to(dest);
            return;
        }

        // Default refusal for same-drive recovery, with explicit high-friction override
        constexpr int ID_BTN_CHOOSE_OTHER = 1001;
        constexpr int ID_BTN_FORCE_SAME = 1002;

        std::wstring body = to_wide(
            "The folder '" + dest + "' resides on the SAME storage drive (" +
            scan_result_->source_device->path() + ") that you are recovering from.\n\n"
            "Writing recovered files back onto the same drive can permanently overwrite deleted "
            "data blocks before they are read (especially when recovering multiple or large files).\n\n"
            "Choose another storage medium (such as a different drive or USB stick), or force "
            "same-drive recovery at your own risk.");

        TASKDIALOG_BUTTON buttons[] = {
            {ID_BTN_CHOOSE_OTHER, L"Choose Another Drive"},
            {ID_BTN_FORCE_SAME,   L"Force Same-Drive Recovery (At My Own Risk)"}
        };
        TASKDIALOGCONFIG tdc{};
        tdc.cbSize = sizeof(tdc);
        tdc.hwndParent = hwnd_;
        tdc.dwFlags = TDF_USE_COMMAND_LINKS | TDF_ALLOW_DIALOG_CANCELLATION;
        tdc.dwCommonButtons = TDCBF_CANCEL_BUTTON;
        tdc.pszWindowTitle = L"Same-Drive Recovery Warning";
        tdc.pszMainIcon = TD_WARNING_ICON;
        tdc.pszMainInstruction = L"Cannot safely recover files back onto the same drive";
        tdc.pszContent = body.c_str();
        tdc.cButtons = ARRAYSIZE(buttons);
        tdc.pButtons = buttons;
        tdc.nDefaultButton = ID_BTN_CHOOSE_OTHER;

        int clicked = IDCANCEL;
        HRESULT hr = TaskDialogIndirect(&tdc, &clicked, nullptr, nullptr);
        if (FAILED(hr)) {
            int ans = MessageBoxW(hwnd_, body.c_str(), L"Same-Drive Recovery Warning",
                                  MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
            clicked = (ans == IDYES) ? ID_BTN_FORCE_SAME : IDCANCEL;
        }

        if (clicked == ID_BTN_CHOOSE_OTHER) {
            continue; // Re-open folder picker so user can immediately pick a different drive
        }
        if (clicked == ID_BTN_FORCE_SAME) {
            start_recovery_to(dest);
        }
        return;
    }
}

void Win32AppWindow::start_recovery_to(const std::string& dest_dir) {
    auto selected = collect_checked_files();
    if (selected.empty() || !scan_result_) return;

    ReadToleranceOptions tol = current_tolerance_options();
    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);
    update_controls_state();

    auto scan_ref = scan_result_;
    SendMessageW(progress_bar_, PBM_SETPOS, 0, 0);
    set_window_utf8(lbl_status_, "Recovering to " + dest_dir + "...");

    worker_ = std::thread([this, scan_ref, selected, dest_dir, tol]() {
        auto last_ui_tick = std::chrono::steady_clock::now();

        auto cb = [&](const RecoveryProgress& rp) {
            auto now = std::chrono::steady_clock::now();
            if (rp.fraction < 1.0 &&
                std::chrono::duration_cast<std::chrono::milliseconds>(now - last_ui_tick).count() < 80) {
                return;
            }
            last_ui_tick = now;
            RecoveryProgress copy = rp;
            post_to_ui([this, copy]() {
                SendMessageW(progress_bar_, PBM_SETPOS,
                             static_cast<int>(std::clamp(copy.fraction, 0.0, 1.0) * 1000.0), 0);
                std::string msg = "Recovering " + std::to_string(copy.files_done) + "/" +
                                  std::to_string(copy.files_total) + ": " + copy.current_file +
                                  " (" + format_bytes(copy.bytes_done) + " / " +
                                  format_bytes(copy.bytes_total) + ")";
                if (copy.bad_regions_skipped > 0) {
                    msg += " \xE2\x80\xA2 " + std::to_string(copy.bad_regions_skipped) + " bad skipped";
                }
                set_window_utf8(lbl_status_, msg);
            });
        };

        RecoverySummary summary = RecoveryEngine::recover_files(
            *scan_ref, selected, dest_dir, cb, cancel_flag_, tol);

        post_to_ui([this, summary, dest_dir]() {
            busy_.store(false);
            update_controls_state();
            SendMessageW(progress_bar_, PBM_SETPOS, 1000, 0);

            std::string body = "Destination: " + dest_dir + "\n\n" +
                               "Recovered files: " + std::to_string(summary.recovered_files) + "\n" +
                               "Total data written: " + format_bytes(summary.total_bytes_written) + "\n";
            if (summary.partial_damaged_files > 0) {
                body += "Partially recovered (bad sectors zero-filled): " +
                        std::to_string(summary.partial_damaged_files) + " file(s), " +
                        std::to_string(summary.total_bad_regions) + " bad region(s) (" +
                        format_bytes(summary.total_unreadable_bytes) + ")\n";
            }
            if (summary.skipped_no_data > 0) {
                body += "Skipped (metadata-only): " + std::to_string(summary.skipped_no_data) + "\n";
            }
            if (summary.failed_files > 0) {
                body += "Failed: " + std::to_string(summary.failed_files) + "\n";
                for (size_t i = 0; i < std::min<size_t>(summary.errors.size(), 5); ++i) {
                    body += "  - " + summary.errors[i] + "\n";
                }
            }
            set_window_utf8(lbl_status_, "Recovery finished: " + std::to_string(summary.recovered_files) +
                                         " file(s) (" + format_bytes(summary.total_bytes_written) + ")");
            show_message_box(summary.cancelled ? "Recovery Cancelled" : "Recovery Complete",
                             body,
                             summary.failed_files > 0 ? MB_ICONWARNING : MB_ICONINFORMATION);
        });
    });
}

void Win32AppWindow::on_about_clicked() {
    std::string msg =
        "Last Writes v1.4.0 (Native Win32 Zero-Dependency Build)\n"
        "Created by David Dahl (DahlTools)\n"
        "GitHub: https://github.com/DahlTools\n"
        "License: GNU General Public License v3.0 or later (GPLv3+)\n\n"
        "Cross-platform low-level ext4, NTFS, exFAT, FAT32 & arbitrary-size raw data recovery tool.\n\n"
        "Features:\n"
        "  \xE2\x80\xA2 Strictly read-only physical & logical disk access (\\\\.\\PhysicalDriveN, \\\\.\\X:, .img/.dd)\n"
        "  \xE2\x80\xA2 Deep Ext4 JBD2 journal, directory slack, ghost extents & orphan 0xF30A leaf stitching\n"
        "  \xE2\x80\xA2 Native NTFS ($MFT + $Bitmap), exFAT & FAT32 deleted file & path reconstruction\n"
        "  \xE2\x80\xA2 Bad-sector error tolerance slider (512 B .. 4 MB) & built-in failing-drive cloner\n"
        "  \xE2\x80\xA2 Live image/text preview, 64-bit Hex Inspector, and .lwscan session save/load";
    show_message_box("About Last Writes", msg);
}

// --- Tree Model, Virtual ListView Rendering, Sorting & Hit Testing ---
void Win32AppWindow::populate_tree_from_scan() {
    std::unordered_set<std::string> prev_expanded;
    for (const WinTreeItem* row : visible_rows_) {
        if (row && row->expanded && row->node && row->node->is_directory) {
            prev_expanded.insert(row->node->full_path);
        }
    }

    root_item_ = std::make_unique<WinTreeItem>();
    if (!scan_result_ || !scan_result_->root) {
        rebuild_visible_rows(false);
        update_selection_summary();
        return;
    }

    WinActiveFilters flt = current_filters();
    populate_children_recursive(root_item_.get(), scan_result_->root, flt);

    if (!prev_expanded.empty()) {
        std::function<void(WinTreeItem*)> restore_exp = [&](WinTreeItem* it) {
            for (auto& ch : it->children) {
                if (ch->node && ch->node->is_directory) {
                    if (prev_expanded.count(ch->node->full_path)) ch->expanded = true;
                    restore_exp(ch.get());
                }
            }
        };
        restore_exp(root_item_.get());
    }

    if (flt.query_lower.size() >= 2) {
        on_expand_all(true, 150);
    } else {
        rebuild_visible_rows(false);
    }
    update_selection_summary();
}

void Win32AppWindow::populate_children_recursive(WinTreeItem* parent_item,
                                                 const std::shared_ptr<TreeNode>& dir_node,
                                                 const WinActiveFilters& flt) {
    if (!dir_node) return;
    for (const auto& ch : dir_node->children) {
        if (!node_matches_filters(*ch, flt)) continue;
        auto item = std::make_unique<WinTreeItem>();
        item->node = ch;
        item->parent = parent_item;
        item->depth = (parent_item == root_item_.get()) ? 0 : (parent_item->depth + 1);
        if (ch->is_directory) {
            populate_children_recursive(item.get(), ch, flt);
        }
        parent_item->children.push_back(std::move(item));
    }
    std::sort(parent_item->children.begin(), parent_item->children.end(),
              [this](const std::unique_ptr<WinTreeItem>& a, const std::unique_ptr<WinTreeItem>& b) {
                  return compare_win_tree_items(a, b, sort_state_);
              });
}

void Win32AppWindow::sort_item_children_recursive(WinTreeItem* item) {
    if (!item || item->children.empty()) return;
    std::sort(item->children.begin(), item->children.end(),
              [this](const std::unique_ptr<WinTreeItem>& a, const std::unique_ptr<WinTreeItem>& b) {
                  return compare_win_tree_items(a, b, sort_state_);
              });
    for (auto& ch : item->children) {
        if (ch->node && ch->node->is_directory) {
            sort_item_children_recursive(ch.get());
        }
    }
}

void Win32AppWindow::rebuild_visible_rows(bool preserve_selection) {
    const WinTreeItem* sel_ptr = nullptr;
    if (preserve_selection) {
        int sel = ListView_GetNextItem(listview_, -1, LVNI_SELECTED);
        if (sel >= 0 && static_cast<size_t>(sel) < visible_rows_.size()) {
            sel_ptr = visible_rows_[static_cast<size_t>(sel)];
        }
    }

    visible_rows_.clear();
    if (root_item_) {
        std::function<void(WinTreeItem*)> walk = [&](WinTreeItem* parent) {
            for (auto& ch : parent->children) {
                visible_rows_.push_back(ch.get());
                if (ch->expanded && ch->node && ch->node->is_directory) {
                    walk(ch.get());
                }
            }
        };
        walk(root_item_.get());
    }

    ListView_SetItemCountEx(listview_, static_cast<int>(visible_rows_.size()),
                            LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);

    if (sel_ptr) {
        for (size_t i = 0; i < visible_rows_.size(); ++i) {
            if (visible_rows_[i] == sel_ptr) {
                ListView_SetItemState(listview_, static_cast<int>(i),
                                      LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                break;
            }
        }
    }
    InvalidateRect(listview_, nullptr, FALSE);
}

void Win32AppWindow::on_filter_changed() {
    if (busy_.load()) {
        rebuild_live_tree_filtered();
        return;
    }
    populate_tree_from_scan();
}

void Win32AppWindow::on_column_clicked(int col_idx) {
    if (col_idx < 0 || col_idx > 6) return;
    auto target = static_cast<WinSortColumn>(col_idx);
    if (sort_state_.column == target) {
        sort_state_.ascending = !sort_state_.ascending;
    } else {
        sort_state_.column = target;
        sort_state_.ascending = (target != WinSortColumn::Size && target != WinSortColumn::Timestamp);
    }
    update_header_sort_arrow();
    if (root_item_) {
        sort_item_children_recursive(root_item_.get());
        rebuild_visible_rows(true);
    }
}

void Win32AppWindow::update_header_sort_arrow() {
    HWND hdr = ListView_GetHeader(listview_);
    if (!hdr) return;
    int active_col = static_cast<int>(sort_state_.column);
    for (int i = 0; i < 7; ++i) {
        HDITEMW hdi{};
        hdi.mask = HDI_FORMAT;
        if (Header_GetItem(hdr, i, &hdi)) {
            hdi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
            if (i == active_col) {
                hdi.fmt |= sort_state_.ascending ? HDF_SORTUP : HDF_SORTDOWN;
            }
            Header_SetItem(hdr, i, &hdi);
        }
    }
}

void Win32AppWindow::set_checked_recursive(WinTreeItem* item, bool checked) {
    if (!item) return;
    item->checked = checked;
    for (auto& ch : item->children) {
        set_checked_recursive(ch.get(), checked);
    }
}

void Win32AppWindow::sync_ancestors_checked(WinTreeItem* item) {
    if (!item) return;
    WinTreeItem* p = item->parent;
    while (p && p != root_item_.get()) {
        bool all_chk = !p->children.empty();
        for (const auto& ch : p->children) {
            if (!ch->checked) {
                all_chk = false;
                break;
            }
        }
        p->checked = all_chk;
        p = p->parent;
    }
}

void Win32AppWindow::on_select_all(bool checked) {
    if (!root_item_) return;
    for (auto& ch : root_item_->children) {
        set_checked_recursive(ch.get(), checked);
    }
    update_selection_summary();
    InvalidateRect(listview_, nullptr, FALSE);
}

void Win32AppWindow::on_expand_all(bool expand, size_t max_folders) {
    if (!root_item_) return;
    size_t count = 0;
    std::function<void(WinTreeItem*)> walk = [&](WinTreeItem* p) {
        for (auto& ch : p->children) {
            if (ch->node && ch->node->is_directory) {
                if (max_folders > 0 && count >= max_folders) return;
                ch->expanded = expand;
                ++count;
                walk(ch.get());
            }
        }
    };
    walk(root_item_.get());
    rebuild_visible_rows(true);
}

void Win32AppWindow::collect_checked_recursive(const WinTreeItem* item,
                                               std::vector<const RecoveredFile*>& out) const {
    if (!item) return;
    for (const auto& ch : item->children) {
        if (!ch->node) continue;
        if (ch->node->is_directory) {
            collect_checked_recursive(ch.get(), out);
        } else if (ch->checked && ch->node->file) {
            out.push_back(ch->node->file.get());
        }
    }
}

std::vector<const RecoveredFile*> Win32AppWindow::collect_checked_files() const {
    std::vector<const RecoveredFile*> out;
    collect_checked_recursive(root_item_.get(), out);
    return out;
}

void Win32AppWindow::update_selection_summary() {
    uint64_t total_listed = 0;
    if (root_item_) {
        for (const auto& ch : root_item_->children) {
            if (ch && ch->node) total_listed += ch->node->file_count;
        }
    }

    auto files = collect_checked_files();
    uint64_t total_bytes = 0;
    for (const auto* f : files) total_bytes += f->size_bytes;

    std::string text;
    if (total_listed > 0) {
        text = std::to_string(total_listed) + (total_listed == 1 ? " item" : " items") + " \xE2\x80\xA2 ";
    }
    text += std::to_string(files.size()) + " selected";
    if (!files.empty()) {
        text += " (" + format_bytes(total_bytes) + ")";
    }
    set_window_utf8(lbl_selection_, text);
    EnableWindow(btn_recover_, (!busy_.load() && !files.empty()) ? TRUE : FALSE);
}

void Win32AppWindow::update_controls_state() {
    bool is_busy = busy_.load();
    bool has_results = (scan_result_ != nullptr && !scan_result_->files.empty());

    EnableWindow(combo_device_, !is_busy);
    EnableWindow(btn_refresh_, !is_busy && !refreshing_devices_.load());
    if (btn_elevate_) EnableWindow(btn_elevate_, !is_busy);
    EnableWindow(btn_options_, !is_busy);
    ShowWindow(btn_scan_, is_busy ? SW_HIDE : SW_SHOW);
    ShowWindow(btn_stop_, is_busy ? SW_SHOW : SW_HIDE);

    if (file_menu_) {
        EnableMenuItem(file_menu_, ID_MENU_OPEN_IMAGE, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
        EnableMenuItem(file_menu_, ID_MENU_LOAD_SCAN, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
        EnableMenuItem(file_menu_, ID_MENU_SAVE_SCAN, MF_BYCOMMAND | ((!is_busy && has_results) ? MF_ENABLED : MF_GRAYED));
        EnableMenuItem(file_menu_, ID_MENU_EXPORT_CSV, MF_BYCOMMAND | ((!is_busy && has_results) ? MF_ENABLED : MF_GRAYED));
        EnableMenuItem(file_menu_, ID_MENU_CLONE_DRIVE, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
    }
    if (options_menu_) {
        EnableMenuItem(options_menu_, ID_OPT_LIVE_FILES, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
        EnableMenuItem(options_menu_, ID_OPT_DIALOG, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
    }
    if (view_menu_) {
        EnableMenuItem(view_menu_, ID_OPT_LIVE_FILES, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
        EnableMenuItem(view_menu_, ID_VIEW_SELECT_ALL, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
        EnableMenuItem(view_menu_, ID_VIEW_CLEAR_SEL, MF_BYCOMMAND | (is_busy ? MF_GRAYED : MF_ENABLED));
    }
    update_selection_summary();
}

int Win32AppWindow::get_icon_index_for_node(const TreeNode& node, bool expanded) {
    if (node.is_directory) {
        return expanded ? icon_folder_open_ : icon_folder_closed_;
    }
    std::string ext;
    if (node.file && !node.file->suggested_ext.empty()) {
        ext = to_lower_ascii(node.file->suggested_ext);
    } else {
        size_t dot = node.name.rfind('.');
        if (dot != std::string::npos && dot + 1 < node.name.size() && node.name.size() - dot <= 10) {
            ext = to_lower_ascii(node.name.substr(dot));
        }
    }
    if (ext.empty() && node.file) {
        switch (node.file->category) {
            case FileCategory::ScriptsAndText: ext = ".txt"; break;
            case FileCategory::Executables:    ext = ".exe"; break;
            case FileCategory::Images:         ext = ".png"; break;
            case FileCategory::Videos:         ext = ".mp4"; break;
            case FileCategory::Audio:          ext = ".mp3"; break;
            case FileCategory::Archives:       ext = ".zip"; break;
            case FileCategory::Documents:      ext = ".pdf"; break;
            case FileCategory::DiskImages:     ext = ".iso"; break;
            default: break;
        }
    }
    if (ext.empty()) return icon_generic_file_;

    auto it = icon_cache_.find(ext);
    if (it != icon_cache_.end()) return it->second;

    std::wstring dummy = L"item" + to_wide(ext);
    SHFILEINFOW sfi{};
    if (SHGetFileInfoW(dummy.c_str(), FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                       SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES)) {
        icon_cache_[ext] = sfi.iIcon;
        return sfi.iIcon;
    }
    return icon_generic_file_;
}

std::wstring Win32AppWindow::get_cell_text(const WinTreeItem* item, int col) const {
    if (!item || !item->node) return {};
    const TreeNode& n = *item->node;
    switch (col) {
        case 0:
            return to_wide(n.name);
        case 1:
            if (n.is_directory) {
                return to_wide(format_bytes(n.total_size) + " (" + std::to_string(n.file_count) + ")");
            }
            return n.file ? to_wide(format_bytes(n.file->size_bytes)) : std::wstring{};
        case 2:
            if (n.is_directory || !n.file) return {};
            return (n.file->inode > 0) ? std::to_wstring(n.file->inode) : L"\u2014";
        case 3:
            if (n.is_directory) return L"Folder";
            return n.file ? to_wide(n.file->detected_type) : std::wstring{};
        case 4:
            if (n.is_directory || !n.file) return {};
            return to_wide(recovery_source_name(n.file->source));
        case 5:
            if (n.is_directory || !n.file) return {};
            return to_wide(status_for_file(*n.file));
        case 6:
            if (n.is_directory || !n.file) return {};
            return to_wide(format_unix_time(n.file->dtime ? n.file->dtime : n.file->mtime));
        default:
            return {};
    }
}

LRESULT Win32AppWindow::on_listview_notify(NMHDR* hdr) {
    switch (hdr->code) {
        case LVN_GETDISPINFOW: {
            auto* di = reinterpret_cast<NMLVDISPINFOW*>(hdr);
            int row = di->item.iItem;
            if (row >= 0 && static_cast<size_t>(row) < visible_rows_.size()) {
                if (di->item.mask & LVIF_TEXT) {
                    std::wstring txt = get_cell_text(visible_rows_[static_cast<size_t>(row)], di->item.iSubItem);
                    if (di->item.pszText && di->item.cchTextMax > 0) {
                        wcsncpy_s(di->item.pszText, static_cast<size_t>(di->item.cchTextMax), txt.c_str(), _TRUNCATE);
                    }
                }
            }
            return 0;
        }

        case NM_CUSTOMDRAW:
            return on_listview_custom_draw(reinterpret_cast<NMLVCUSTOMDRAW*>(hdr));

        case NM_CLICK:
            on_listview_click(reinterpret_cast<NMITEMACTIVATE*>(hdr), false);
            return 0;

        case NM_DBLCLK:
            on_listview_click(reinterpret_cast<NMITEMACTIVATE*>(hdr), true);
            return 0;

        case LVN_ITEMCHANGED: {
            auto* nmlv = reinterpret_cast<NMLISTVIEW*>(hdr);
            if ((nmlv->uChanged & LVIF_STATE) &&
                ((nmlv->uNewState & LVIS_SELECTED) != (nmlv->uOldState & LVIS_SELECTED))) {
                update_details_for_selected();
            }
            return 0;
        }

        case LVN_ODSTATECHANGED:
            update_details_for_selected();
            return 0;

        case LVN_COLUMNCLICK: {
            auto* nmlv = reinterpret_cast<NMLISTVIEW*>(hdr);
            on_column_clicked(nmlv->iSubItem);
            return 0;
        }

        case LVN_KEYDOWN: {
            auto* kd = reinterpret_cast<NMLVKEYDOWN*>(hdr);
            on_listview_keydown(kd->wVKey);
            return 0;
        }
    }
    return 0;
}

LRESULT Win32AppWindow::on_listview_custom_draw(NMLVCUSTOMDRAW* cd) {
    DWORD stage = cd->nmcd.dwDrawStage;
    if (stage == CDDS_PREPAINT) {
        return CDRF_NOTIFYITEMDRAW;
    }
    if (stage == CDDS_ITEMPREPAINT) {
        return CDRF_NOTIFYSUBITEMDRAW;
    }
    if (stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
        int row = static_cast<int>(cd->nmcd.dwItemSpec);
        if (row < 0 || static_cast<size_t>(row) >= visible_rows_.size()) {
            return CDRF_DODEFAULT;
        }
        WinTreeItem* item = visible_rows_[static_cast<size_t>(row)];
        if (!item || !item->node) return CDRF_DODEFAULT;

        bool selected = (ListView_GetItemState(listview_, row, LVIS_SELECTED) & LVIS_SELECTED) != 0;
        bool has_focus = (GetFocus() == listview_);

        if (cd->iSubItem > 0) {
            if (!selected && cd->iSubItem == 5 && item->node->file) {
                int r = status_rank(*item->node->file);
                if (r == 0) cd->clrText = RGB(20, 128, 56);           // Good (green)
                else if (r == 3 || r == 4) cd->clrText = RGB(180, 92, 0); // Incomplete / Overwritten (amber)
                else if (r == 5) cd->clrText = RGB(115, 122, 132);    // Metadata Only (gray)
                return CDRF_NEWFONT;
            }
            return CDRF_DODEFAULT;
        }

        // Custom-draw Column 0 (Name): Indent + Expand Chevron + Themed Checkbox + Explorer Icon + Filename
        RECT rc_bounds{};
        ListView_GetItemRect(listview_, row, &rc_bounds, LVIR_BOUNDS);
        int col0_w = ListView_GetColumnWidth(listview_, 0);
        RECT rc_col0 = rc_bounds;
        rc_col0.right = rc_col0.left + col0_w;

        HDC hdc = cd->nmcd.hdc;
        int saved_dc = SaveDC(hdc);
        IntersectClipRect(hdc, rc_col0.left, rc_col0.top, rc_col0.right, rc_col0.bottom);

        COLORREF bg_col = GetSysColor(COLOR_WINDOW);
        COLORREF fg_col = GetSysColor(COLOR_WINDOWTEXT);
        if (selected) {
            bg_col = has_focus ? RGB(204, 232, 255) : RGB(229, 235, 241);
            fg_col = RGB(12, 20, 32);
        } else if ((row & 1) == 1) {
            bg_col = RGB(250, 251, 253);
        }

        HBRUSH bg_brush = CreateSolidBrush(bg_col);
        FillRect(hdc, &rc_col0, bg_brush);
        DeleteObject(bg_brush);

        int mid_y = (rc_col0.top + rc_col0.bottom) / 2;
        int x = rc_col0.left + px(6) + item->depth * px(18);

        // 1. Directory Expand/Collapse Chevron
        int arrow_sz = px(16);
        if (item->node->is_directory) {
            RECT rc_arr{x, mid_y - arrow_sz / 2, x + arrow_sz, mid_y + arrow_sz / 2};
            HPEN pen = CreatePen(PS_SOLID, 1, RGB(185, 194, 206));
            HGDIOBJ old_pen = SelectObject(hdc, pen);
            HGDIOBJ old_br = SelectObject(hdc, GetStockObject(HOLLOW_BRUSH));
            RoundRect(hdc, rc_arr.left, rc_arr.top, rc_arr.right, rc_arr.bottom, px(3), px(3));
            SelectObject(hdc, old_br);
            SelectObject(hdc, old_pen);
            DeleteObject(pen);

            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(45, 55, 70));
            SelectObject(hdc, bold_font_ ? bold_font_ : ui_font_);
            DrawTextW(hdc, item->expanded ? L"\u25BE" : L"\u25B8", -1, &rc_arr,
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        x += arrow_sz + px(5);

        // 2. Themed Checkbox
        int chk_sz = px(16);
        RECT rc_chk{x, mid_y - chk_sz / 2, x + chk_sz, mid_y + chk_sz / 2};
        HTHEME htheme = OpenThemeData(listview_, L"BUTTON");
        if (htheme) {
            DrawThemeBackground(htheme, hdc, BP_CHECKBOX,
                                item->checked ? CBS_CHECKEDNORMAL : CBS_UNCHECKEDNORMAL,
                                &rc_chk, nullptr);
            CloseThemeData(htheme);
        } else {
            DrawFrameControl(hdc, &rc_chk, DFC_BUTTON,
                             DFCS_BUTTONCHECK | (item->checked ? DFCS_CHECKED : 0));
        }
        x += chk_sz + px(6);

        // 3. Native Windows Explorer File/Folder Icon
        if (sys_img_list_) {
            int cx_ico = 16, cy_ico = 16;
            ImageList_GetIconSize(sys_img_list_, &cx_ico, &cy_ico);
            int icon_idx = get_icon_index_for_node(*item->node, item->expanded);
            if (icon_idx >= 0) {
                ImageList_Draw(sys_img_list_, icon_idx, hdc, x, mid_y - cy_ico / 2, ILD_TRANSPARENT);
            }
            x += cx_ico + px(6);
        }

        // 4. Node Name
        RECT rc_txt{x, rc_col0.top, std::max(x, static_cast<int>(rc_col0.right) - px(4)), rc_col0.bottom};
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, fg_col);
        SelectObject(hdc, item->node->is_directory ? (bold_font_ ? bold_font_ : ui_font_) : ui_font_);
        std::wstring wname = to_wide(item->node->name);
        DrawTextW(hdc, wname.c_str(), -1, &rc_txt,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        RestoreDC(hdc, saved_dc);
        return CDRF_SKIPDEFAULT;
    }
    return CDRF_DODEFAULT;
}

void Win32AppWindow::on_listview_click(NMITEMACTIVATE* ia, bool is_dblclk) {
    int row = ia->iItem;
    if (row < 0 || static_cast<size_t>(row) >= visible_rows_.size()) return;
    WinTreeItem* item = visible_rows_[static_cast<size_t>(row)];
    if (!item || !item->node) return;

    RECT rc_bounds{};
    ListView_GetItemRect(listview_, row, &rc_bounds, LVIR_BOUNDS);
    int col0_w = ListView_GetColumnWidth(listview_, 0);
    int mx = ia->ptAction.x;

    if (mx >= rc_bounds.left && mx < rc_bounds.left + col0_w) {
        int arrow_x = rc_bounds.left + px(6) + item->depth * px(18);
        int arrow_sz = px(16);
        int chk_x = arrow_x + arrow_sz + px(5);
        int chk_sz = px(16);

        // Hit-test expand/collapse chevron
        if (item->node->is_directory && mx >= arrow_x - px(2) && mx <= arrow_x + arrow_sz + px(3)) {
            item->expanded = !item->expanded;
            rebuild_visible_rows(true);
            return;
        }
        // Hit-test checkbox
        if (!is_dblclk && mx >= chk_x - px(2) && mx <= chk_x + chk_sz + px(3)) {
            set_checked_recursive(item, !item->checked);
            sync_ancestors_checked(item);
            update_selection_summary();
            InvalidateRect(listview_, nullptr, FALSE);
            return;
        }
    }

    if (is_dblclk) {
        if (item->node->is_directory) {
            item->expanded = !item->expanded;
            rebuild_visible_rows(true);
        } else if (!show_inspector_) {
            show_inspector_ = true;
            SendMessageW(btn_inspector_, BM_SETCHECK, BST_CHECKED, 0);
            on_inspector_toggle_changed();
        }
    }
}

void Win32AppWindow::on_listview_keydown(WORD vk) {
    int row = ListView_GetNextItem(listview_, -1, LVNI_SELECTED);
    if (row < 0 || static_cast<size_t>(row) >= visible_rows_.size()) return;
    WinTreeItem* item = visible_rows_[static_cast<size_t>(row)];
    if (!item || !item->node) return;

    if (vk == VK_SPACE) {
        set_checked_recursive(item, !item->checked);
        sync_ancestors_checked(item);
        update_selection_summary();
        InvalidateRect(listview_, nullptr, FALSE);
    } else if (vk == VK_RIGHT && item->node->is_directory && !item->expanded) {
        item->expanded = true;
        rebuild_visible_rows(true);
    } else if (vk == VK_LEFT) {
        if (item->node->is_directory && item->expanded) {
            item->expanded = false;
            rebuild_visible_rows(true);
        } else if (item->parent && item->parent != root_item_.get()) {
            for (size_t i = 0; i < visible_rows_.size(); ++i) {
                if (visible_rows_[i] == item->parent) {
                    ListView_SetItemState(listview_, row, 0, LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_SetItemState(listview_, static_cast<int>(i),
                                          LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_EnsureVisible(listview_, static_cast<int>(i), FALSE);
                    break;
                }
            }
        }
    }
}

// --- Details Strip, Live GDI+ Image & Text Preview, and 64-bit Hex View ---
void Win32AppWindow::update_details_for_selected() {
    int row = ListView_GetNextItem(listview_, -1, LVNI_SELECTED);
    if (row < 0 || static_cast<size_t>(row) >= visible_rows_.size()) {
        active_file_.reset();
        set_window_utf8(lbl_details_, "Click any file or folder in the tree to inspect details.");
        update_inspector_views();
        return;
    }

    WinTreeItem* item = visible_rows_[static_cast<size_t>(row)];
    if (!item || !item->node) return;
    const TreeNode& node = *item->node;

    if (node.is_directory) {
        active_file_.reset();
        std::string s = "Folder: " + node.full_path + "   |   " +
                        std::to_string(node.file_count) + " item(s), " + format_bytes(node.total_size);
        set_window_utf8(lbl_details_, s);
        update_inspector_views();
    } else if (node.file) {
        active_file_ = node.file;
        hex_offset_ = 0;
        const auto& f = *node.file;
        std::string s = "Path: " + f.full_path +
                        "   |   Size: " + format_bytes(f.size_bytes) +
                        " (" + std::to_string(f.size_bytes) + " B)";
        if (f.incomplete_extents) {
            s += "   |   Mapped: " + format_bytes(f.mapped_bytes);
        }
        if (f.overwritten_blocks > 0) {
            s += "   |   Overwritten: " + std::to_string(f.overwritten_blocks) +
                 "/" + std::to_string(f.total_data_blocks);
        }
        if (f.inode > 0) s += "   |   Inode/Clus: " + std::to_string(f.inode);
        if (f.primary_offset > 0) {
            char ob[48];
            std::snprintf(ob, sizeof(ob), "   |   Offset: 0x%llX",
                          static_cast<unsigned long long>(f.primary_offset));
            s += ob;
        }
        s += "   |   Extents: " + std::to_string(f.runs.size());
        set_window_utf8(lbl_details_, s);
        update_inspector_views();
    }
}

void Win32AppWindow::on_inspector_toggle_changed() {
    sync_menu_checks();
    layout_controls();
    if (show_inspector_) {
        update_inspector_views();
    }
}

void Win32AppWindow::update_inspector_views() {
    if (!show_inspector_) return;
    int cur_tab = TabCtrl_GetCurSel(tab_inspector_);
    if (cur_tab == 0) {
        update_preview_view();
    } else {
        update_hex_view();
    }
}

void Win32AppWindow::update_preview_view() {
    preview_gdi_image_.reset();
    if (preview_img_stream_) {
        preview_img_stream_->Release();
        preview_img_stream_ = nullptr;
    }

    auto show_text_mode = [&](const std::string& header, const std::wstring& body) {
        set_window_utf8(lbl_preview_info_, header);
        SetWindowTextW(edit_preview_text_, body.c_str());
        ShowWindow(canvas_preview_img_, SW_HIDE);
        ShowWindow(edit_preview_text_, SW_SHOW);
    };

    if (!active_file_) {
        show_text_mode("Select a file to preview.",
                       L"Select a file in the tree above to preview images, text/scripts, or metadata.");
        return;
    }

    const auto& f = *active_file_;
    if (!f.has_data || !scan_result_ || !scan_result_->source_device || !scan_result_->source_device->is_open()) {
        std::string m = "File: " + f.full_path + "\nType: " + f.detected_type +
                        "\nSize: " + format_bytes(f.size_bytes) +
                        "\nStatus: " + status_for_file(f) +
                        "\n\n(No data blocks available or source device is not currently open.)";
        show_text_mode(f.name + " \xE2\x80\x94 Preview unavailable",
                       to_edit_crlf_wide(m.data(), m.size()));
        return;
    }

    // 1. Live Native GDI+ Image Preview (PNG / JPEG / GIF / BMP / TIFF / ICO, <= 24 MiB)
    constexpr uint64_t kMaxImagePreview = 24ULL * 1024 * 1024;
    if (f.category == FileCategory::Images && f.size_bytes > 0 && f.size_bytes <= kMaxImagePreview) {
        std::vector<uint8_t> img_bytes(static_cast<size_t>(f.size_bytes));
        size_t got = RecoveryEngine::read_file_slice(*scan_result_, f, 0, img_bytes.data(), img_bytes.size());
        if (got > 0) {
            IStream* mem_stream = SHCreateMemStream(img_bytes.data(), static_cast<UINT>(got));
            if (mem_stream) {
                auto gimg = std::unique_ptr<Gdiplus::Image>(Gdiplus::Image::FromStream(mem_stream));
                if (gimg && gimg->GetLastStatus() == Gdiplus::Ok && gimg->GetWidth() > 0 && gimg->GetHeight() > 0) {
                    UINT w = gimg->GetWidth();
                    UINT h = gimg->GetHeight();
                    preview_gdi_image_ = std::move(gimg);
                    preview_img_stream_ = mem_stream;

                    set_window_utf8(lbl_preview_info_,
                        f.name + "  (" + std::to_string(w) + " \xC3\x97 " + std::to_string(h) +
                        " \xE2\x80\xA2 " + format_bytes(f.size_bytes) + ")");
                    ShowWindow(edit_preview_text_, SW_HIDE);
                    ShowWindow(canvas_preview_img_, SW_SHOW);
                    InvalidateRect(canvas_preview_img_, nullptr, TRUE);
                    return;
                }
                gimg.reset();
                mem_stream->Release();
            }
        }
    }

    // 2. Live Text / Script / JSON / XML Preview (first 64 KiB)
    constexpr size_t kMaxTextPreview = 64 * 1024;
    std::vector<uint8_t> buf(std::min<size_t>(kMaxTextPreview,
                             static_cast<size_t>(std::min<uint64_t>(f.size_bytes, kMaxTextPreview))));
    size_t got = buf.empty() ? 0 : RecoveryEngine::read_file_slice(*scan_result_, f, 0, buf.data(), buf.size());
    bool looks_text = (f.category == FileCategory::ScriptsAndText) ||
                      (got > 0 && is_plausible_text_block(buf.data(), std::min<size_t>(got, 4096)));

    if (looks_text && got > 0) {
        std::string hdr = f.name + "  \xE2\x80\x94 Text preview (" + format_bytes(got);
        if (f.size_bytes > got) hdr += " of " + format_bytes(f.size_bytes);
        hdr += ")";
        show_text_mode(hdr, to_edit_crlf_wide(reinterpret_cast<const char*>(buf.data()), got));
        return;
    }

    // 3. Structured Metadata Summary Card
    char off_buf[48];
    std::snprintf(off_buf, sizeof(off_buf), "0x%llX", static_cast<unsigned long long>(f.primary_offset));
    std::string meta = "Full Path:        " + f.full_path +
                       "\nDetected Type:    " + f.detected_type +
                       "\nSize:             " + format_bytes(f.size_bytes) + " (" + std::to_string(f.size_bytes) + " bytes)" +
                       "\nMapped Data:      " + format_bytes(f.mapped_bytes) +
                       "\nRecovery Source:  " + recovery_source_name(f.source) +
                       "\nStatus:           " + status_for_file(f) +
                       "\nPrimary Offset:   " + off_buf +
                       "   |   Extents/Runs: " + std::to_string(f.runs.size()) +
                       "\n\nSwitch to the '64-bit Hex View' tab to inspect raw bytes at any offset (including the file tail).";
    show_text_mode(f.name + "  \xE2\x80\x94 Binary / Container Summary",
                   to_edit_crlf_wide(meta.data(), meta.size()));
}

void Win32AppWindow::paint_image_preview(HDC hdc, const RECT& rc) {
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;

    HDC mem_dc = CreateCompatibleDC(hdc);
    HBITMAP mem_bmp = CreateCompatibleBitmap(hdc, w, h);
    HGDIOBJ old_bmp = SelectObject(mem_dc, mem_bmp);

    HBRUSH bg = CreateSolidBrush(RGB(30, 34, 40));
    RECT local_rc{0, 0, w, h};
    FillRect(mem_dc, &local_rc, bg);
    DeleteObject(bg);

    if (preview_gdi_image_ && preview_gdi_image_->GetWidth() > 0 && preview_gdi_image_->GetHeight() > 0) {
        Gdiplus::Graphics g(mem_dc);
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);

        double iw = static_cast<double>(preview_gdi_image_->GetWidth());
        double ih = static_cast<double>(preview_gdi_image_->GetHeight());
        int margin = px(8);
        double aw = std::max(1.0, static_cast<double>(w - 2 * margin));
        double ah = std::max(1.0, static_cast<double>(h - 2 * margin));
        double scale = std::min({1.0, aw / iw, ah / ih});
        if (iw < aw * 0.25 && ih < ah * 0.25) {
            // Allow modest upscale up to 4x for tiny icons/thumbnails while keeping aspect ratio
            scale = std::min({4.0, aw / iw, ah / ih});
        }

        int dw = std::max(1, static_cast<int>(std::lround(iw * scale)));
        int dh = std::max(1, static_cast<int>(std::lround(ih * scale)));
        int dx = (w - dw) / 2;
        int dy = (h - dh) / 2;

        g.DrawImage(preview_gdi_image_.get(), Gdiplus::Rect(dx, dy, dw, dh));
    }

    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp);
    DeleteDC(mem_dc);
}

void Win32AppWindow::on_hex_jump(uint64_t new_offset) {
    if (!active_file_) return;
    if (new_offset >= active_file_->size_bytes && active_file_->size_bytes > 0) {
        new_offset = (active_file_->size_bytes > 4096)
                     ? ((active_file_->size_bytes - 4096) & ~15ULL)
                     : 0;
    }
    hex_offset_ = new_offset & ~15ULL;
    update_hex_view();
}

void Win32AppWindow::on_hex_goto_entered() {
    std::string txt = get_window_utf8(edit_hex_goto_);
    if (txt.empty()) return;
    try {
        uint64_t off = std::stoull(txt, nullptr, 0);
        on_hex_jump(off);
    } catch (...) {
    }
}

void Win32AppWindow::update_hex_view() {
    if (!active_file_) {
        set_window_utf8(lbl_hex_info_, "Select a file in the tree to view raw hex.");
        SetWindowTextW(edit_hex_dump_, L"");
        return;
    }

    const auto& f = *active_file_;
    if (!f.has_data) {
        set_window_utf8(lbl_hex_info_, f.name + " \xE2\x80\x94 Metadata only");
        SetWindowTextW(edit_hex_dump_, L"(No data blocks available for this entry.)");
        return;
    }
    if (!scan_result_ || !scan_result_->source_device || !scan_result_->source_device->is_open()) {
        set_window_utf8(lbl_hex_info_, f.name + " \xE2\x80\x94 Source device not open");
        SetWindowTextW(edit_hex_dump_, L"(Wait for scan to finish or re-open the drive/image to inspect bytes.)");
        return;
    }

    constexpr size_t kWindowBytes = 4096;
    std::vector<uint8_t> buf(kWindowBytes);
    size_t got = RecoveryEngine::read_file_slice(*scan_result_, f, hex_offset_, buf.data(), kWindowBytes);

    char hdr[256];
    std::snprintf(hdr, sizeof(hdr), "%s  |  0x%llX .. 0x%llX  (%zu B of %s)",
                  f.name.c_str(),
                  static_cast<unsigned long long>(hex_offset_),
                  static_cast<unsigned long long>(hex_offset_ + got),
                  got,
                  format_bytes(f.size_bytes).c_str());
    set_window_utf8(lbl_hex_info_, hdr);

    if (got == 0) {
        SetWindowTextW(edit_hex_dump_, L"(0 bytes at this offset)");
        return;
    }

    std::string dump;
    dump.reserve((got / 16 + 2) * 84);
    char line[128];

    for (size_t row = 0; row < got; row += 16) {
        size_t n = std::min<size_t>(16, got - row);
        int pos = std::snprintf(line, sizeof(line), "%012llX  ",
                                static_cast<unsigned long long>(hex_offset_ + row));
        for (size_t c = 0; c < 16; ++c) {
            if (c == 8) line[pos++] = ' ';
            if (c < n) {
                pos += std::snprintf(line + pos, sizeof(line) - pos, "%02X ", buf[row + c]);
            } else {
                line[pos++] = ' ';
                line[pos++] = ' ';
                line[pos++] = ' ';
            }
        }
        line[pos++] = ' ';
        line[pos++] = '|';
        for (size_t c = 0; c < n; ++c) {
            uint8_t b = buf[row + c];
            line[pos++] = (b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.';
        }
        line[pos++] = '|';
        line[pos++] = '\r';
        line[pos++] = '\n';
        dump.append(line, static_cast<size_t>(pos));
    }

    std::wstring wdump = to_wide(dump);
    SetWindowTextW(edit_hex_dump_, wdump.c_str());
}

} // namespace oer

#endif // _WIN32
