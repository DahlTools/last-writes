// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commctrl.h>
#include <objidl.h>
#include <gdiplus.h>

#include "core/block_device.hpp"
#include "core/recovery_engine.hpp"

#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace oer {

enum class WinSortColumn : int {
    Name = 0,
    Size = 1,
    Inode = 2,
    DetectedType = 3,
    RecoverySource = 4,
    Status = 5,
    Timestamp = 6
};

struct WinSortState {
    WinSortColumn column = WinSortColumn::Name;
    bool ascending = true;
};

struct WinActiveFilters {
    std::string query_lower;
    int category_index = 0;
    bool good_only = false;
    bool large_only = false; // >= 100 MiB
    bool extensionless_only = false;
    bool show_existing = false;
};

struct WinTreeItem {
    std::shared_ptr<TreeNode> node;
    WinTreeItem* parent = nullptr;
    std::vector<std::unique_ptr<WinTreeItem>> children;
    int depth = 0;
    bool expanded = false;
    bool checked = false;
};

class Win32AppWindow {
public:
    explicit Win32AppWindow(HINSTANCE hinst);
    ~Win32AppWindow();

    bool create_and_show(int nCmdShow);
    int run_message_loop();

private:
    static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK PreviewCanvasProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK OptionsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK HexEditSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
                                                UINT_PTR uIdSubclass, DWORD_PTR dwRefData);

    LRESULT handle_message(UINT msg, WPARAM wParam, LPARAM lParam);

    int px(int logical_px) const;
    void rebuild_fonts();
    void create_menus();
    void build_child_controls();
    void layout_controls();
    void sync_menu_checks();

    void post_to_ui(std::function<void()> fn);
    void drain_ui_queue();

    // Device & elevation helpers
    bool is_running_as_admin() const;
    void on_elevate_clicked();
    void refresh_devices();
    void set_custom_image_path(const std::string& path);
    std::string selected_source_path() const;
    ReadToleranceOptions current_tolerance_options() const;
    WinActiveFilters current_filters() const;

    // Primary user actions
    void on_open_image_clicked();
    void on_scan_clicked();
    void on_stop_clicked();
    void on_recover_clicked();
    bool on_save_scan_clicked();
    void on_load_scan_clicked();
    void on_clone_drive_clicked();
    void on_export_csv_clicked();
    void on_options_dialog_clicked();
    void on_live_files_toggled();
    void on_filters_popup_clicked();
    void on_about_clicked();

    void start_recovery_to(const std::string& dest_dir);
    void start_clone_to(const std::string& source_path, const std::string& dest_img);
    void show_message_box(const std::string& title, const std::string& detail, UINT icon_flags = MB_ICONINFORMATION);

    // Tree model, virtual ListView, sorting & filtering
    void populate_tree_from_scan();
    void populate_children_recursive(WinTreeItem* parent_item,
                                     const std::shared_ptr<TreeNode>& dir_node,
                                     const WinActiveFilters& flt);
    void sort_item_children_recursive(WinTreeItem* item);
    void rebuild_visible_rows(bool preserve_selection = true);
    void on_filter_changed();
    void on_column_clicked(int col_idx);
    void on_select_all(bool checked);
    void on_expand_all(bool expand, size_t max_folders = 0);
    void set_checked_recursive(WinTreeItem* item, bool checked);
    void sync_ancestors_checked(WinTreeItem* item);
    void collect_checked_recursive(const WinTreeItem* item, std::vector<const RecoveredFile*>& out) const;
    std::vector<const RecoveredFile*> collect_checked_files() const;
    void update_selection_summary();
    void update_controls_state();

    // Live incremental scan insertion
    void flush_live_discovered_files();
    void rebuild_live_tree_filtered();
    void insert_live_file_into_tree(const RecoveredFile& f);

    // Virtual ListView custom drawing & hit testing
    LRESULT on_listview_notify(NMHDR* hdr);
    LRESULT on_listview_custom_draw(NMLVCUSTOMDRAW* cd);
    void on_listview_click(NMITEMACTIVATE* ia, bool is_dblclk);
    void on_listview_keydown(WORD vk);
    std::wstring get_cell_text(const WinTreeItem* item, int col) const;
    int get_icon_index_for_node(const TreeNode& node, bool expanded);
    void update_header_sort_arrow();

    // Details & Collapsible Tabbed Inspector (Image/Text Preview + 64-bit Hex View)
    void update_details_for_selected();
    void on_inspector_toggle_changed();
    void update_inspector_views();
    void update_preview_view();
    void update_hex_view();
    void on_hex_jump(uint64_t new_offset);
    void on_hex_goto_entered();
    void paint_image_preview(HDC hdc, const RECT& rc);

    // File dialogs (modern Windows Explorer IFileOpenDialog / IFileSaveDialog)
    std::string pick_open_file(const wchar_t* title, const wchar_t* filter_name, const wchar_t* filter_spec);
    std::string pick_save_file(const wchar_t* title, const wchar_t* default_name,
                               const wchar_t* filter_name, const wchar_t* filter_spec, const wchar_t* default_ext);
    std::string pick_folder(const wchar_t* title);

    HINSTANCE hinst_ = nullptr;
    HWND hwnd_ = nullptr;
    UINT dpi_ = 96;
    HFONT ui_font_ = nullptr;
    HFONT bold_font_ = nullptr;
    HFONT mono_font_ = nullptr;
    HMENU menu_bar_ = nullptr;
    HMENU file_menu_ = nullptr;
    HMENU options_menu_ = nullptr;
    HMENU view_menu_ = nullptr;
    HIMAGELIST sys_img_list_ = nullptr;
    std::unordered_map<std::string, int> icon_cache_;
    int icon_folder_closed_ = -1;
    int icon_folder_open_ = -1;
    int icon_generic_file_ = -1;

    // Row 1 controls
    HWND lbl_source_ = nullptr;
    HWND combo_device_ = nullptr;
    HWND btn_refresh_ = nullptr;
    HWND btn_elevate_ = nullptr;
    HWND btn_options_ = nullptr;
    HWND btn_scan_ = nullptr;
    HWND btn_stop_ = nullptr;
    HWND btn_recover_ = nullptr;

    // Row 2 controls
    HWND edit_search_ = nullptr;
    HWND combo_category_ = nullptr;
    HWND btn_filters_ = nullptr;
    HWND btn_inspector_ = nullptr;
    HWND lbl_selection_ = nullptr;

    // Row 3 main tree & splitter & tabbed inspector
    HWND listview_ = nullptr;
    bool show_inspector_ = false;
    int inspector_height_logical_ = 255;
    bool dragging_splitter_ = false;
    int drag_start_y_ = 0;
    int drag_start_height_ = 0;

    HWND tab_inspector_ = nullptr;
    // Preview tab controls
    HWND lbl_preview_info_ = nullptr;
    HWND canvas_preview_img_ = nullptr;
    HWND edit_preview_text_ = nullptr;
    std::unique_ptr<Gdiplus::Image> preview_gdi_image_;
    IStream* preview_img_stream_ = nullptr;

    // Hex tab controls
    HWND lbl_hex_info_ = nullptr;
    HWND btn_hex_start_ = nullptr;
    HWND btn_hex_prev_ = nullptr;
    HWND btn_hex_next_ = nullptr;
    HWND btn_hex_tail_ = nullptr;
    HWND edit_hex_goto_ = nullptr;
    HWND btn_hex_go_ = nullptr;
    HWND edit_hex_dump_ = nullptr;

    // Row 4 & 5 details + status + progress
    HWND lbl_details_ = nullptr;
    HWND lbl_status_ = nullptr;
    HWND progress_bar_ = nullptr;

    // Options state (identical defaults to Linux GTK 4 GUI)
    bool opt_fs_meta_ = true;
    bool opt_ext4_journal_ = true;
    bool opt_raw_carve_ = true;
    bool opt_text_noext_ = true;
    bool opt_live_files_ = false;
    bool opt_bad_sector_tol_ = true;
    int opt_skip_idx_ = 0; // 0..5 -> 512 B .. 4 MB
    uint32_t opt_retries_ = 1;

    // Quick filters state
    bool flt_good_only_ = false;
    bool flt_large_only_ = false;
    bool flt_noext_only_ = false;

    // Data & Tree state
    std::vector<DeviceInfo> devices_;
    std::string custom_image_path_;
    std::shared_ptr<ScanResult> scan_result_;
    bool results_saved_ = false;
    WinSortState sort_state_;
    std::unique_ptr<WinTreeItem> root_item_;
    std::vector<WinTreeItem*> visible_rows_;
    std::shared_ptr<RecoveredFile> active_file_;
    uint64_t hex_offset_ = 0;

    // Background worker & UI task queue
    std::atomic<bool> busy_{false};
    std::atomic<bool> refreshing_devices_{false};
    std::atomic<bool> cancel_flag_{false};
    std::thread worker_;
    std::thread device_worker_;
    std::mutex ui_queue_mutex_;
    std::vector<std::function<void()>> ui_queue_;

    // Live scan discovery batching
    std::mutex live_mutex_;
    std::deque<RecoveredFile> pending_live_files_;
    std::vector<RecoveredFile> live_discovered_files_;
    std::unordered_map<std::string, WinTreeItem*> live_dir_items_;
};

} // namespace oer

#endif // _WIN32
