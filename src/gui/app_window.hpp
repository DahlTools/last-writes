// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"
#include "core/recovery_engine.hpp"
#include "gui/tree_item.hpp"

#include <array>
#include <atomic>
#include <gtk/gtk.h>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace oer {

enum class SortColumn : int {
    Name = 0,
    Size = 1,
    Inode = 2,
    DetectedType = 3,
    RecoverySource = 4,
    Status = 5,
    Timestamp = 6
};

struct SortState {
    SortColumn column = SortColumn::Name;
    bool ascending = true;
};

struct ActiveFilters {
    std::string query_lower;
    int category_index = 0;
    bool good_only = false;
    bool large_only = false;         // >= 100 MiB
    bool extensionless_only = false;
    bool show_existing = false;
};

class AppWindow {
public:
    explicit AppWindow(GtkApplication* app);
    ~AppWindow();

    void present();

private:
    void build_ui();
    void install_css();
    void refresh_devices();
    void set_custom_image_path(const std::string& path);
    std::string selected_source_path() const;
    ReadToleranceOptions current_tolerance_options() const;
    ActiveFilters current_filters() const;

    void on_open_image_clicked();
    void on_scan_clicked();
    void on_stop_clicked();
    void on_recover_clicked();
    void on_save_scan_clicked();
    void on_load_scan_clicked();
    void on_clone_drive_clicked();
    void on_export_csv_clicked();
    void on_about_clicked();
    void on_filter_changed();
    void on_live_files_toggled();
    void on_sort_changed();
    void on_skip_slider_changed();
    void on_select_all(bool checked);
    void on_expand_all(bool expand, uint64_t max_folders = 0);
    void cancel_expand_job();
    bool step_expand_job();

    // Live incremental tree insertion & live filtering/sorting while scanning
    void flush_live_discovered_files();
    void rebuild_live_tree_filtered();
    void insert_live_file_into_tree(const RecoveredFile& f,
                                    std::unordered_set<OerTreeItem*>* dirty_dirs = nullptr);
    void resort_all_stores();

    void populate_tree_from_scan();
    void update_selection_summary();
    void update_details_for_item(OerTreeItem* item);
    void update_inspector_views();
    void update_preview_view();
    void update_hex_view();
    void on_inspector_toggle_changed();
    void on_hex_jump(uint64_t new_offset);
    void on_hex_goto_entered();
    void update_controls_state();

    void start_recovery_to(const std::string& dest_dir);
    void start_clone_to(const std::string& source_path, const std::string& dest_img);
    void show_message_dialog(const std::string& title, const std::string& detail);
    std::vector<const RecoveredFile*> collect_checked_files() const;

    GtkWidget* window_ = nullptr;

    // Header bar popovers & menu buttons
    GtkWidget* file_menu_btn_ = nullptr;
    GtkWidget* file_popover_ = nullptr;
    GtkWidget* menu_open_img_btn_ = nullptr;
    GtkWidget* menu_save_scan_btn_ = nullptr;
    GtkWidget* menu_load_scan_btn_ = nullptr;
    GtkWidget* menu_clone_btn_ = nullptr;
    GtkWidget* menu_export_csv_btn_ = nullptr;

    // Top controls (compact 2-row responsive toolbar)
    GtkWidget* device_dropdown_ = nullptr;
    GtkWidget* refresh_btn_ = nullptr;
    GtkWidget* scan_btn_ = nullptr;
    GtkWidget* stop_btn_ = nullptr;
    GtkWidget* recover_btn_ = nullptr;

    // Scan & Bad-Sector Tolerance options (inside Options popover)
    GtkWidget* opt_fs_meta_ = nullptr;
    GtkWidget* opt_ext4_journal_ = nullptr;
    GtkWidget* opt_raw_carve_ = nullptr;
    GtkWidget* opt_text_noext_ = nullptr;
    GtkWidget* opt_live_files_ = nullptr;
    GtkWidget* opt_bad_sector_tol_ = nullptr;
    GtkWidget* opt_skip_scale_ = nullptr;
    GtkWidget* opt_skip_label_ = nullptr;
    GtkWidget* opt_retries_spin_ = nullptr;

    // Filter & View bar
    GtkWidget* search_entry_ = nullptr;
    GtkWidget* category_dropdown_ = nullptr;
    GtkWidget* filters_menu_btn_ = nullptr;
    GtkWidget* filters_popover_ = nullptr;
    GtkWidget* flt_good_only_ = nullptr;
    GtkWidget* flt_large_only_ = nullptr;
    GtkWidget* flt_noext_only_ = nullptr;
    GtkWidget* select_all_btn_ = nullptr;
    GtkWidget* clear_sel_btn_ = nullptr;
    GtkWidget* inspector_toggle_btn_ = nullptr;
    GtkWidget* selection_label_ = nullptr;

    // Tree / ColumnView & Collapsible Tabbed Inspector
    GtkWidget* main_paned_ = nullptr;
    GtkWidget* column_view_ = nullptr;
    std::array<GtkColumnViewColumn*, 7> columns_{};
    GListStore* root_store_ = nullptr;
    GtkTreeListModel* tree_model_ = nullptr;
    GtkSingleSelection* row_selection_ = nullptr;
    SortState sort_state_;

    // Inspector container (Preview tab + Hex View tab)
    GtkWidget* inspector_panel_ = nullptr;
    GtkWidget* inspector_notebook_ = nullptr;

    // Preview tab widgets
    GtkWidget* preview_stack_ = nullptr;
    GtkWidget* preview_info_label_ = nullptr;
    GtkWidget* preview_picture_ = nullptr;
    GtkWidget* preview_text_view_ = nullptr;
    GtkWidget* preview_meta_label_ = nullptr;

    // Hex tab widgets
    GtkWidget* hex_info_label_ = nullptr;
    GtkWidget* hex_start_btn_ = nullptr;
    GtkWidget* hex_prev_btn_ = nullptr;
    GtkWidget* hex_next_btn_ = nullptr;
    GtkWidget* hex_tail_btn_ = nullptr;
    GtkWidget* hex_goto_entry_ = nullptr;
    GtkWidget* hex_text_view_ = nullptr;

    std::shared_ptr<RecoveredFile> active_file_;
    uint64_t hex_offset_ = 0;

    // Bottom info & progress
    GtkWidget* details_label_ = nullptr;
    GtkWidget* status_label_ = nullptr;
    GtkWidget* progress_bar_ = nullptr;

    // State
    std::vector<DeviceInfo> devices_;
    std::string custom_image_path_;
    std::shared_ptr<ScanResult> scan_result_;
    bool results_saved_ = false;
    bool force_close_ = false;
    std::atomic<bool> busy_{false};
    std::atomic<bool> cancel_flag_{false};
    std::thread worker_;
    bool suppress_check_cb_ = false;

    // Live incremental scan propagation state
    std::mutex live_mutex_;
    std::vector<RecoveredFile> pending_live_files_;
    std::vector<RecoveredFile> live_discovered_files_;
    std::unordered_map<std::string, OerTreeItem*> live_dir_items_;
    guint live_flush_timer_id_ = 0;

    // Non-blocking chunked expand/collapse job state (never freezes the UI!)
    guint expand_idle_id_ = 0;
    guint expand_cursor_ = 0;
    uint64_t expand_toggled_count_ = 0;
    uint64_t expand_limit_ = 0; // 0 = unlimited
    bool expand_target_state_ = true;
};

} // namespace oer
