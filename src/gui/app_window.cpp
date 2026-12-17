// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "gui/app_window.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"
#include "core/platform_utils.hpp"
#include "core/scan_session.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <unordered_set>

namespace oer {

namespace {

// Discrete bad-sector skip sizes for the Options slider (index 0..5)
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

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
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

const char* icon_for_node(const TreeNode& node, bool expanded = false) {
    if (node.is_directory) {
        return expanded ? "folder-open-symbolic" : "folder-symbolic";
    }
    if (!node.file) return "text-x-generic-symbolic";
    switch (node.file->category) {
        case FileCategory::Images:         return "image-x-generic-symbolic";
        case FileCategory::Videos:         return "video-x-generic-symbolic";
        case FileCategory::Audio:          return "audio-x-generic-symbolic";
        case FileCategory::Archives:       return "package-x-generic-symbolic";
        case FileCategory::Documents:      return "x-office-document-symbolic";
        case FileCategory::Databases:      return "drive-multidisk-symbolic";
        case FileCategory::Executables:    return "application-x-executable-symbolic";
        case FileCategory::DiskImages:     return "drive-harddisk-symbolic";
        case FileCategory::ScriptsAndText: return "text-x-script-symbolic";
        case FileCategory::Other:          return "text-x-generic-symbolic";
    }
    return "text-x-generic-symbolic";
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

gint compare_tree_items(gconstpointer a_ptr, gconstpointer b_ptr, gpointer user_data) {
    auto* a_item = OER_TREE_ITEM(const_cast<gpointer>(a_ptr));
    auto* b_item = OER_TREE_ITEM(const_cast<gpointer>(b_ptr));
    const auto* st = static_cast<const SortState*>(user_data);

    auto na = oer_tree_item_get_node(a_item);
    auto nb = oer_tree_item_get_node(b_item);
    if (!na || !nb) return 0;

    if (na->is_directory != nb->is_directory) {
        return na->is_directory ? -1 : 1;
    }

    int cmp = 0;

    if (na->is_directory) {
        if (st->column == SortColumn::Size) {
            if (na->total_size < nb->total_size) cmp = -1;
            else if (na->total_size > nb->total_size) cmp = 1;
            else cmp = compare_ci(na->name, nb->name);
        } else {
            bool sa = is_special_group(na->name);
            bool sb = is_special_group(nb->name);
            if (st->column == SortColumn::Name && sa != sb) {
                cmp = sa ? 1 : -1;
            } else {
                cmp = compare_ci(na->name, nb->name);
            }
        }
    } else if (na->file && nb->file) {
        const auto& fa = *na->file;
        const auto& fb = *nb->file;

        switch (st->column) {
            case SortColumn::Name:
                cmp = compare_ci(fa.name, fb.name);
                break;
            case SortColumn::Size:
                if (fa.size_bytes < fb.size_bytes) cmp = -1;
                else if (fa.size_bytes > fb.size_bytes) cmp = 1;
                break;
            case SortColumn::Inode:
                if (fa.inode < fb.inode) cmp = -1;
                else if (fa.inode > fb.inode) cmp = 1;
                break;
            case SortColumn::DetectedType:
                cmp = compare_ci(fa.detected_type, fb.detected_type);
                break;
            case SortColumn::RecoverySource:
                cmp = compare_ci(recovery_source_name(fa.source), recovery_source_name(fb.source));
                break;
            case SortColumn::Status: {
                int ra = status_rank(fa);
                int rb = status_rank(fb);
                if (ra != rb) cmp = (ra < rb) ? -1 : 1;
                else cmp = compare_ci(status_for_file(fa), status_for_file(fb));
                break;
            }
            case SortColumn::Timestamp: {
                uint64_t ta = fa.dtime ? fa.dtime : fa.mtime;
                uint64_t tb = fb.dtime ? fb.dtime : fb.mtime;
                if (ta < tb) cmp = -1;
                else if (ta > tb) cmp = 1;
                break;
            }
        }

        if (cmp == 0) {
            cmp = compare_ci(fa.name, fb.name);
        }
    }

    return st->ascending ? cmp : -cmp;
}

void sort_store_recursive(GListStore* store, SortState* state) {
    if (!store) return;
    g_list_store_sort(store, compare_tree_items, state);
    guint n = g_list_model_get_n_items(G_LIST_MODEL(store));
    for (guint i = 0; i < n; ++i) {
        auto* item = static_cast<OerTreeItem*>(g_list_model_get_item(G_LIST_MODEL(store), i));
        GListStore* children = oer_tree_item_get_children(item);
        if (children) {
            sort_store_recursive(children, state);
        }
        g_object_unref(item);
    }
}

struct IdleClosure {
    std::function<void()> fn;
};

gboolean run_idle_closure(gpointer data) {
    auto* c = static_cast<IdleClosure*>(data);
    if (c && c->fn) c->fn();
    delete c;
    return G_SOURCE_REMOVE;
}

void post_to_ui(std::function<void()> fn) {
    auto* c = new IdleClosure{std::move(fn)};
    g_idle_add(run_idle_closure, c);
}

GListModel* create_child_model(gpointer item_ptr, gpointer /*user_data*/) {
    auto* item = OER_TREE_ITEM(item_ptr);
    GListStore* children = oer_tree_item_get_children(item);
    if (!children) return nullptr;
    return G_LIST_MODEL(g_object_ref(children));
}

bool file_matches_filters(const RecoveredFile& f, const ActiveFilters& flt) {
    if (!f.is_deleted && !flt.show_existing) return false;
    if (flt.category_index > 0) {
        FileCategory target = static_cast<FileCategory>(flt.category_index - 1);
        if (f.category != target) return false;
    }
    if (flt.good_only) {
        if (status_rank(f) != 0) return false;
    }
    if (flt.large_only) {
        if (f.size_bytes < 100ULL * 1024 * 1024) return false;
    }
    if (flt.extensionless_only) {
        if (f.name.find('.') != std::string::npos) return false;
    }
    if (flt.query_lower.empty()) return true;

    std::string hay = to_lower(f.name + " " + f.full_path + " " + f.detected_type);
    if (f.inode > 0) hay += " " + std::to_string(f.inode);
    return hay.find(flt.query_lower) != std::string::npos;
}

bool node_matches_filters(const TreeNode& node, const ActiveFilters& flt) {
    if (node.is_directory) {
        for (const auto& ch : node.children) {
            if (node_matches_filters(*ch, flt)) return true;
        }
        return false;
    }
    if (!node.file) return false;
    return file_matches_filters(*node.file, flt);
}

void populate_store_recursive(GListStore* store,
                              const std::shared_ptr<TreeNode>& dir_node,
                              OerTreeItem* parent_item,
                              const ActiveFilters& flt,
                              SortState* sort_state) {
    if (!dir_node) return;
    for (const auto& ch : dir_node->children) {
        if (!node_matches_filters(*ch, flt)) continue;
        OerTreeItem* item = oer_tree_item_new(ch, parent_item);
        if (ch->is_directory) {
            populate_store_recursive(oer_tree_item_get_children(item), ch, item, flt, sort_state);
        }
        g_list_store_insert_sorted(store, item, compare_tree_items, sort_state);
        g_object_unref(item);
    }
}

void collect_checked_recursive(GListStore* store, std::vector<const RecoveredFile*>& out) {
    if (!store) return;
    guint n = g_list_model_get_n_items(G_LIST_MODEL(store));
    for (guint i = 0; i < n; ++i) {
        auto* item = static_cast<OerTreeItem*>(g_list_model_get_item(G_LIST_MODEL(store), i));
        auto node = oer_tree_item_get_node(item);
        if (node) {
            if (node->is_directory) {
                collect_checked_recursive(oer_tree_item_get_children(item), out);
            } else if (oer_tree_item_is_checked(item) && node->file) {
                out.push_back(node->file.get());
            }
        }
        g_object_unref(item);
    }
}

std::vector<std::string> split_path_components(const std::string& path) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : path) {
        if (c == '/' || c == '\\') {
            if (!cur.empty()) { parts.push_back(cur); cur.clear(); }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

struct NameCellWidgets {
    GtkTreeExpander* expander = nullptr;
    GtkButton* arrow_btn = nullptr;
    GtkCheckButton* check = nullptr;
    GtkImage* icon = nullptr;
    GtkLabel* label = nullptr;
    GtkTreeListRow* bound_row = nullptr;
    OerTreeItem* bound_item = nullptr;
    gulong arrow_clicked_id = 0;
    gulong row_expanded_id = 0;
    gulong check_toggled_id = 0;
    gulong item_notify_id = 0;
};

void sync_arrow_visual(NameCellWidgets* w) {
    if (!w || !w->bound_row || !w->bound_item) return;
    auto node = oer_tree_item_get_node(w->bound_item);
    if (!node) return;
    if (node->is_directory) {
        bool expanded = gtk_tree_list_row_get_expanded(w->bound_row) != FALSE;
        gtk_button_set_label(w->arrow_btn, expanded ? "▾" : "▸");
        gtk_widget_set_sensitive(GTK_WIDGET(w->arrow_btn), TRUE);
        gtk_widget_set_opacity(GTK_WIDGET(w->arrow_btn), 1.0);
        gtk_image_set_from_icon_name(w->icon, icon_for_node(*node, expanded));
    } else {
        gtk_button_set_label(w->arrow_btn, " ");
        gtk_widget_set_sensitive(GTK_WIDGET(w->arrow_btn), FALSE);
        gtk_widget_set_opacity(GTK_WIDGET(w->arrow_btn), 0.0);
        gtk_image_set_from_icon_name(w->icon, icon_for_node(*node, false));
    }
}

int dummy_gtk_sort_func(gconstpointer, gconstpointer, gpointer) {
    return 0;
}

GtkWidget* make_popover_menu_button(const char* label) {
    GtkWidget* btn = gtk_button_new_with_label(label);
    gtk_button_set_has_frame(GTK_BUTTON(btn), FALSE);
    gtk_widget_set_halign(btn, GTK_ALIGN_FILL);
    GtkWidget* child = gtk_button_get_child(GTK_BUTTON(btn));
    if (GTK_IS_LABEL(child)) {
        gtk_label_set_xalign(GTK_LABEL(child), 0.0f);
    }
    return btn;
}

} // namespace

AppWindow::AppWindow(GtkApplication* app) {
    window_ = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window_), "Last Writes — Ext4, NTFS, exFAT, FAT32 & Raw Recovery");
    if (GdkDisplay* disp = gdk_display_get_default()) {
        GtkIconTheme* theme = gtk_icon_theme_get_for_display(disp);
        gtk_icon_theme_add_search_path(theme, "assets/icons");
        gtk_icon_theme_add_search_path(theme, "../assets/icons");
    }
    gtk_window_set_default_icon_name("org.lastwrites.app");
    // Compact default that fits comfortably on 1280x720 / 1366x768 laptops and scales cleanly on 4K
    gtk_window_set_default_size(GTK_WINDOW(window_), 1080, 680);

    auto on_close_request = +[](GtkWindow*, gpointer user_data) -> gboolean {
        auto* self = static_cast<AppWindow*>(user_data);
        if (self->force_close_) return FALSE;

        if (self->busy_.load()) {
            GtkAlertDialog* dlg = gtk_alert_dialog_new("%s", "Operation in Progress");
            gtk_alert_dialog_set_detail(dlg,
                "A scan, recovery, or drive clone operation is currently running.\n\n"
                "Are you sure you want to cancel the operation and quit Last Writes?");
            const char* btns[] = {"Keep Running", "Cancel & Quit", nullptr};
            gtk_alert_dialog_set_buttons(dlg, btns);
            gtk_alert_dialog_set_default_button(dlg, 0);
            gtk_alert_dialog_set_cancel_button(dlg, 0);
            gtk_alert_dialog_choose(dlg, GTK_WINDOW(self->window_), nullptr,
                +[](GObject* src, GAsyncResult* res, gpointer data) {
                    auto* w = static_cast<AppWindow*>(data);
                    GError* err = nullptr;
                    int ch = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, &err);
                    if (err) { g_error_free(err); return; }
                    if (ch == 1) {
                        w->cancel_flag_.store(true);
                        w->force_close_ = true;
                        gtk_window_close(GTK_WINDOW(w->window_));
                    }
                }, self);
            g_object_unref(dlg);
            return TRUE;
        }

        if (self->scan_result_ && !self->scan_result_->files.empty() && !self->results_saved_) {
            GtkAlertDialog* dlg = gtk_alert_dialog_new("%s", "Save scan results before quitting?");
            std::string detail =
                "You have " + std::to_string(self->scan_result_->files.size()) +
                " unsaved scan result(s) in memory.\n\n"
                "If you quit now without saving, you will need to re-scan the drive later.";
            gtk_alert_dialog_set_detail(dlg, detail.c_str());
            const char* btns[] = {"Stay Open", "Save Results (.lwscan)...", "Quit Without Saving", nullptr};
            gtk_alert_dialog_set_buttons(dlg, btns);
            gtk_alert_dialog_set_default_button(dlg, 0);
            gtk_alert_dialog_set_cancel_button(dlg, 0);
            gtk_alert_dialog_choose(dlg, GTK_WINDOW(self->window_), nullptr,
                +[](GObject* src, GAsyncResult* res, gpointer data) {
                    auto* w = static_cast<AppWindow*>(data);
                    GError* err = nullptr;
                    int ch = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, &err);
                    if (err) { g_error_free(err); return; }
                    if (ch == 1) {
                        w->on_save_scan_clicked();
                    } else if (ch == 2) {
                        w->force_close_ = true;
                        gtk_window_close(GTK_WINDOW(w->window_));
                    }
                }, self);
            g_object_unref(dlg);
            return TRUE;
        }
        return FALSE;
    };
    g_signal_connect(window_, "close-request", G_CALLBACK(on_close_request), this);

    install_css();
    build_ui();
    refresh_devices();
    update_controls_state();
}

AppWindow::~AppWindow() {
    cancel_flag_.store(true);
    cancel_expand_job();
    if (live_flush_timer_id_ != 0) {
        g_source_remove(live_flush_timer_id_);
        live_flush_timer_id_ = 0;
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    for (auto& [k, item] : live_dir_items_) {
        if (item) g_object_unref(item);
    }
    live_dir_items_.clear();
    g_clear_object(&row_selection_);
    g_clear_object(&tree_model_);
    g_clear_object(&root_store_);
}

void AppWindow::present() {
    gtk_window_present(GTK_WINDOW(window_));
}

void AppWindow::install_css() {
    static const char* kCss = R"(
        button.oer-tree-arrow {
            min-width: 22px;
            min-height: 22px;
            padding: 0px 2px;
            margin: 0px;
            font-weight: 700;
            font-size: 14px;
            border: 1px solid alpha(currentColor, 0.22);
            border-radius: 4px;
            background: alpha(currentColor, 0.05);
        }
        button.oer-tree-arrow:hover {
            background: alpha(currentColor, 0.14);
        }
        button.oer-tree-arrow:disabled {
            border-color: transparent;
            background: transparent;
        }
        textview.oer-mono-view {
            font-family: monospace;
            font-size: 10pt;
        }
        .oer-dim-label {
            opacity: 0.78;
            font-size: 9.5pt;
        }
    )";
    GtkCssProvider* provider = gtk_css_provider_new();
    gtk_css_provider_load_from_string(provider, kCss);
    gtk_style_context_add_provider_for_display(
        gdk_display_get_default(),
        GTK_STYLE_PROVIDER(provider),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);
}

void AppWindow::build_ui() {
    // Use the native OS/WM titlebar (XFCE/GNOME/KDE/Windows) instead of GTK CSD
    // so minimize/maximize/close buttons are always crisp and visible on every theme!
    GtkWidget* root_vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top(root_vbox, 6);
    gtk_widget_set_margin_bottom(root_vbox, 8);
    gtk_widget_set_margin_start(root_vbox, 10);
    gtk_widget_set_margin_end(root_vbox, 10);
    gtk_window_set_child(GTK_WINDOW(window_), root_vbox);

    // --- Row 0: Slim Menu Strip (File | Options | About) ---
    GtkWidget* menu_strip = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(root_vbox), menu_strip);

    file_menu_btn_ = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(file_menu_btn_), "File");
    gtk_widget_set_tooltip_text(file_menu_btn_, "Open image, save/load scan results, clone drive, export CSV");

    GtkWidget* file_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_margin_top(file_box, 6);
    gtk_widget_set_margin_bottom(file_box, 6);
    gtk_widget_set_margin_start(file_box, 6);
    gtk_widget_set_margin_end(file_box, 6);

    menu_open_img_btn_ = make_popover_menu_button("Open Disk Image (.img / .dd)...");
    g_signal_connect_swapped(menu_open_img_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->file_popover_));
                                 self->on_open_image_clicked();
                             }), this);
    gtk_box_append(GTK_BOX(file_box), menu_open_img_btn_);

    gtk_box_append(GTK_BOX(file_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    menu_save_scan_btn_ = make_popover_menu_button("Save Scan Results (.lwscan)...");
    g_signal_connect_swapped(menu_save_scan_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->file_popover_));
                                 self->on_save_scan_clicked();
                             }), this);
    gtk_box_append(GTK_BOX(file_box), menu_save_scan_btn_);

    menu_load_scan_btn_ = make_popover_menu_button("Load Scan Results (.lwscan)...");
    g_signal_connect_swapped(menu_load_scan_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->file_popover_));
                                 self->on_load_scan_clicked();
                             }), this);
    gtk_box_append(GTK_BOX(file_box), menu_load_scan_btn_);

    menu_export_csv_btn_ = make_popover_menu_button("Export File List (CSV)...");
    g_signal_connect_swapped(menu_export_csv_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->file_popover_));
                                 self->on_export_csv_clicked();
                             }), this);
    gtk_box_append(GTK_BOX(file_box), menu_export_csv_btn_);

    gtk_box_append(GTK_BOX(file_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    menu_clone_btn_ = make_popover_menu_button("Clone Drive to Image (.img) — Bad-Sector Tolerant...");
    g_signal_connect_swapped(menu_clone_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->file_popover_));
                                 self->on_clone_drive_clicked();
                             }), this);
    gtk_box_append(GTK_BOX(file_box), menu_clone_btn_);

    file_popover_ = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(file_popover_), file_box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(file_menu_btn_), file_popover_);
    gtk_box_append(GTK_BOX(menu_strip), file_menu_btn_);

    // Options Popover (Scan + Bad-Sector Skip Slider!)
    GtkWidget* opt_btn = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(opt_btn), "Options");
    gtk_widget_set_tooltip_text(opt_btn, "Scan engine & bad-sector error tolerance settings");

    GtkWidget* opt_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 7);
    gtk_widget_set_margin_top(opt_box, 10);
    gtk_widget_set_margin_bottom(opt_box, 10);
    gtk_widget_set_margin_start(opt_box, 12);
    gtk_widget_set_margin_end(opt_box, 12);
    gtk_widget_set_size_request(opt_box, 320, -1);

    GtkWidget* opt_title = gtk_label_new(nullptr);
    gtk_label_set_markup(GTK_LABEL(opt_title), "<b>Scan Engine</b>");
    gtk_widget_set_halign(opt_title, GTK_ALIGN_START);
    gtk_box_append(GTK_BOX(opt_box), opt_title);

    opt_fs_meta_ = gtk_check_button_new_with_label("Filesystem Metadata (ext4 / NTFS / exFAT / FAT32)");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_fs_meta_), TRUE);
    gtk_box_append(GTK_BOX(opt_box), opt_fs_meta_);

    opt_ext4_journal_ = gtk_check_button_new_with_label("Deep Ext4 JBD2 Journal & Ghost Extents");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_ext4_journal_), TRUE);
    gtk_box_append(GTK_BOX(opt_box), opt_ext4_journal_);

    opt_raw_carve_ = gtk_check_button_new_with_label("Raw File Carving (any size, bytes to TB)");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_raw_carve_), TRUE);
    gtk_box_append(GTK_BOX(opt_box), opt_raw_carve_);

    opt_text_noext_ = gtk_check_button_new_with_label("Detect extensionless text, scripts & binaries");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_text_noext_), TRUE);
    gtk_box_append(GTK_BOX(opt_box), opt_text_noext_);

    opt_live_files_ = gtk_check_button_new_with_label("Also list existing (non-deleted) files");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_live_files_), FALSE);
    g_signal_connect_swapped(opt_live_files_, "toggled",
                             G_CALLBACK(+[](AppWindow* self) { self->on_live_files_toggled(); }), this);
    gtk_box_append(GTK_BOX(opt_box), opt_live_files_);

    gtk_box_append(GTK_BOX(opt_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    GtkWidget* tol_title = gtk_label_new(nullptr);
    gtk_label_set_markup(GTK_LABEL(tol_title), "<b>Bad-Sector Error Tolerance</b>");
    gtk_widget_set_halign(tol_title, GTK_ALIGN_START);
    gtk_box_append(GTK_BOX(opt_box), tol_title);

    opt_bad_sector_tol_ = gtk_check_button_new_with_label("Skip unreadable sectors & salvage partial files");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_bad_sector_tol_), TRUE);
    gtk_box_append(GTK_BOX(opt_box), opt_bad_sector_tol_);

    opt_skip_label_ = gtk_label_new("Skip size on read error: 512 B (Max precision)");
    gtk_widget_set_halign(opt_skip_label_, GTK_ALIGN_START);
    gtk_box_append(GTK_BOX(opt_box), opt_skip_label_);

    opt_skip_scale_ = gtk_scale_new_with_range(GTK_ORIENTATION_HORIZONTAL, 0.0, 5.0, 1.0);
    gtk_scale_set_draw_value(GTK_SCALE(opt_skip_scale_), FALSE);
    gtk_range_set_round_digits(GTK_RANGE(opt_skip_scale_), 0);
    gtk_range_set_value(GTK_RANGE(opt_skip_scale_), 0.0); // Default: 512 B precision
    for (int m = 0; m <= 5; ++m) {
        gtk_scale_add_mark(GTK_SCALE(opt_skip_scale_), static_cast<double>(m), GTK_POS_BOTTOM, nullptr);
    }
    g_signal_connect_swapped(opt_skip_scale_, "value-changed",
                             G_CALLBACK(+[](AppWindow* self) { self->on_skip_slider_changed(); }), this);
    gtk_box_append(GTK_BOX(opt_box), opt_skip_scale_);

    GtkWidget* retry_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(retry_row), gtk_label_new("Retries per bad region:"));
    opt_retries_spin_ = gtk_spin_button_new_with_range(0.0, 5.0, 1.0);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(opt_retries_spin_), 1.0);
    gtk_box_append(GTK_BOX(retry_row), opt_retries_spin_);
    gtk_box_append(GTK_BOX(opt_box), retry_row);

    GtkWidget* opt_popover = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(opt_popover), opt_box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(opt_btn), opt_popover);
    gtk_box_append(GTK_BOX(menu_strip), opt_btn);

    GtkWidget* menu_spacer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(menu_spacer, TRUE);
    gtk_box_append(GTK_BOX(menu_strip), menu_spacer);

    GtkWidget* fs_badge = gtk_label_new("Ext4 • NTFS • exFAT • FAT32 • Raw (GPLv3)");
    gtk_widget_add_css_class(fs_badge, "oer-dim-label");
    gtk_box_append(GTK_BOX(menu_strip), fs_badge);

    GtkWidget* about_btn = gtk_button_new_with_label("About");
    gtk_widget_set_tooltip_text(about_btn, "About Last Writes (GPLv3+)");
    g_signal_connect_swapped(about_btn, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_about_clicked(); }), this);
    gtk_box_append(GTK_BOX(menu_strip), about_btn);

    gtk_box_append(GTK_BOX(root_vbox), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    // --- Row 1: Drive Selector & Primary Actions (Only 4 controls — ultra clean on laptops!) ---
    GtkWidget* top_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(root_vbox), top_bar);

    gtk_box_append(GTK_BOX(top_bar), gtk_label_new("Source:"));

    device_dropdown_ = gtk_drop_down_new(nullptr, nullptr);
    gtk_widget_set_hexpand(device_dropdown_, TRUE);
    gtk_box_append(GTK_BOX(top_bar), device_dropdown_);

    refresh_btn_ = gtk_button_new_with_label("Refresh");
    gtk_widget_set_tooltip_text(refresh_btn_, "Refresh drives, partitions & VeraCrypt/dm-crypt devices");
    g_signal_connect_swapped(refresh_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->refresh_devices(); }), this);
    gtk_box_append(GTK_BOX(top_bar), refresh_btn_);

    scan_btn_ = gtk_button_new_with_label("Scan");
    gtk_widget_add_css_class(scan_btn_, "suggested-action");
    g_signal_connect_swapped(scan_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_scan_clicked(); }), this);
    gtk_box_append(GTK_BOX(top_bar), scan_btn_);

    stop_btn_ = gtk_button_new_with_label("Stop");
    gtk_widget_add_css_class(stop_btn_, "destructive-action");
    gtk_widget_set_visible(stop_btn_, FALSE);
    g_signal_connect_swapped(stop_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_stop_clicked(); }), this);
    gtk_box_append(GTK_BOX(top_bar), stop_btn_);

    recover_btn_ = gtk_button_new_with_label("Recover...");
    gtk_widget_add_css_class(recover_btn_, "suggested-action");
    gtk_widget_set_sensitive(recover_btn_, FALSE);
    g_signal_connect_swapped(recover_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_recover_clicked(); }), this);
    gtk_box_append(GTK_BOX(top_bar), recover_btn_);

    // --- Row 2: Search, Category, Smart Filters Popover & Inspector Toggle ---
    GtkWidget* filter_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(root_vbox), filter_bar);

    search_entry_ = gtk_search_entry_new();
    gtk_search_entry_set_placeholder_text(GTK_SEARCH_ENTRY(search_entry_),
                                          "Search name, path, type, or inode...");
    gtk_widget_set_hexpand(search_entry_, TRUE);
    g_signal_connect_swapped(search_entry_, "search-changed",
                             G_CALLBACK(+[](AppWindow* self) { self->on_filter_changed(); }), this);
    gtk_box_append(GTK_BOX(filter_bar), search_entry_);

    const char* categories[] = {
        "All Types",
        "Documents",
        "Images",
        "Videos",
        "Audio",
        "Archives",
        "Databases",
        "Executables",
        "Disk Images",
        "Scripts & Text",
        "Other",
        nullptr
    };
    category_dropdown_ = gtk_drop_down_new_from_strings(categories);
    g_signal_connect_swapped(category_dropdown_, "notify::selected",
                             G_CALLBACK(+[](AppWindow* self) { self->on_filter_changed(); }), this);
    gtk_box_append(GTK_BOX(filter_bar), category_dropdown_);

    // Compact "Filters & View" popover keeps Row 2 narrow enough for 1280px laptops!
    filters_menu_btn_ = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(filters_menu_btn_), "Filters & Tree");

    GtkWidget* flt_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top(flt_box, 8);
    gtk_widget_set_margin_bottom(flt_box, 8);
    gtk_widget_set_margin_start(flt_box, 10);
    gtk_widget_set_margin_end(flt_box, 10);

    GtkWidget* flt_lbl = gtk_label_new(nullptr);
    gtk_label_set_markup(GTK_LABEL(flt_lbl), "<b>Quick Filters</b>");
    gtk_widget_set_halign(flt_lbl, GTK_ALIGN_START);
    gtk_box_append(GTK_BOX(flt_box), flt_lbl);

    flt_good_only_ = gtk_check_button_new_with_label("Good integrity only");
    g_signal_connect_swapped(flt_good_only_, "toggled",
                             G_CALLBACK(+[](AppWindow* self) { self->on_filter_changed(); }), this);
    gtk_box_append(GTK_BOX(flt_box), flt_good_only_);

    flt_large_only_ = gtk_check_button_new_with_label("Large files only (≥ 100 MB)");
    g_signal_connect_swapped(flt_large_only_, "toggled",
                             G_CALLBACK(+[](AppWindow* self) { self->on_filter_changed(); }), this);
    gtk_box_append(GTK_BOX(flt_box), flt_large_only_);

    flt_noext_only_ = gtk_check_button_new_with_label("Extensionless files only");
    g_signal_connect_swapped(flt_noext_only_, "toggled",
                             G_CALLBACK(+[](AppWindow* self) { self->on_filter_changed(); }), this);
    gtk_box_append(GTK_BOX(flt_box), flt_noext_only_);

    gtk_box_append(GTK_BOX(flt_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    GtkWidget* tree_act_row1 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    select_all_btn_ = gtk_button_new_with_label("Select All");
    g_signal_connect_swapped(select_all_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_select_all(true); }), this);
    gtk_box_append(GTK_BOX(tree_act_row1), select_all_btn_);

    clear_sel_btn_ = gtk_button_new_with_label("Clear Selection");
    g_signal_connect_swapped(clear_sel_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_select_all(false); }), this);
    gtk_box_append(GTK_BOX(tree_act_row1), clear_sel_btn_);
    gtk_box_append(GTK_BOX(flt_box), tree_act_row1);

    GtkWidget* tree_act_row2 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget* exp_btn = gtk_button_new_with_label("Expand All");
    g_signal_connect_swapped(exp_btn, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->filters_popover_));
                                 self->on_expand_all(true, 0);
                             }), this);
    gtk_box_append(GTK_BOX(tree_act_row2), exp_btn);

    GtkWidget* col_btn = gtk_button_new_with_label("Collapse All");
    g_signal_connect_swapped(col_btn, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gtk_popover_popdown(GTK_POPOVER(self->filters_popover_));
                                 self->on_expand_all(false, 0);
                             }), this);
    gtk_box_append(GTK_BOX(tree_act_row2), col_btn);
    gtk_box_append(GTK_BOX(flt_box), tree_act_row2);

    filters_popover_ = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(filters_popover_), flt_box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(filters_menu_btn_), filters_popover_);
    gtk_box_append(GTK_BOX(filter_bar), filters_menu_btn_);

    inspector_toggle_btn_ = gtk_toggle_button_new_with_label("Inspector");
    gtk_widget_set_tooltip_text(inspector_toggle_btn_, "Toggle Preview & 64-bit Hex Inspector panel");
    g_signal_connect_swapped(inspector_toggle_btn_, "toggled",
                             G_CALLBACK(+[](AppWindow* self) { self->on_inspector_toggle_changed(); }), this);
    gtk_box_append(GTK_BOX(filter_bar), inspector_toggle_btn_);

    selection_label_ = gtk_label_new("0 selected");
    gtk_widget_set_margin_start(selection_label_, 4);
    gtk_box_append(GTK_BOX(filter_bar), selection_label_);

    // --- Row 3: Expandable Sortable File Tree ---
    root_store_ = g_list_store_new(OER_TYPE_TREE_ITEM);
    tree_model_ = gtk_tree_list_model_new(
        G_LIST_MODEL(g_object_ref(root_store_)),
        FALSE,
        FALSE,
        create_child_model,
        nullptr,
        nullptr);

    row_selection_ = gtk_single_selection_new(G_LIST_MODEL(g_object_ref(tree_model_)));
    gtk_single_selection_set_autoselect(row_selection_, FALSE);
    g_signal_connect_swapped(row_selection_, "notify::selected-item",
                             G_CALLBACK(+[](AppWindow* self) {
                                 gpointer obj = gtk_single_selection_get_selected_item(self->row_selection_);
                                 if (!obj) {
                                     self->update_details_for_item(nullptr);
                                     return;
                                 }
                                 GtkTreeListRow* row = GTK_TREE_LIST_ROW(obj);
                                 auto* item = OER_TREE_ITEM(gtk_tree_list_row_get_item(row));
                                 self->update_details_for_item(item);
                                 g_object_unref(item);
                             }), this);

    column_view_ = gtk_column_view_new(GTK_SELECTION_MODEL(g_object_ref(row_selection_)));
    gtk_column_view_set_show_row_separators(GTK_COLUMN_VIEW(column_view_), TRUE);
    gtk_column_view_set_show_column_separators(GTK_COLUMN_VIEW(column_view_), FALSE);

    auto on_row_activate = +[](GtkColumnView*, guint pos, gpointer user_data) {
        auto* self = static_cast<AppWindow*>(user_data);
        GtkTreeListRow* row = gtk_tree_list_model_get_row(self->tree_model_, pos);
        if (row) {
            if (gtk_tree_list_row_is_expandable(row)) {
                gboolean cur = gtk_tree_list_row_get_expanded(row);
                gtk_tree_list_row_set_expanded(row, !cur);
            }
            g_object_unref(row);
        }
    };
    g_signal_connect(column_view_, "activate", G_CALLBACK(on_row_activate), this);

    auto attach_clickable_sorter = [&](GtkColumnViewColumn* col, size_t idx) {
        GtkCustomSorter* s = gtk_custom_sorter_new(dummy_gtk_sort_func, nullptr, nullptr);
        gtk_column_view_column_set_sorter(col, GTK_SORTER(s));
        g_object_unref(s);
        columns_[idx] = col;
    };

    // Column 0: Name
    {
        GtkListItemFactory* factory = gtk_signal_list_item_factory_new();

        auto on_name_setup = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer) {
            auto* w = new NameCellWidgets();
            w->expander = GTK_TREE_EXPANDER(gtk_tree_expander_new());
            gtk_tree_expander_set_hide_expander(w->expander, TRUE);
            gtk_tree_expander_set_indent_for_depth(w->expander, TRUE);
            gtk_tree_expander_set_indent_for_icon(w->expander, FALSE);

            GtkWidget* hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
            w->arrow_btn = GTK_BUTTON(gtk_button_new_with_label("▸"));
            gtk_widget_add_css_class(GTK_WIDGET(w->arrow_btn), "oer-tree-arrow");
            gtk_widget_set_focusable(GTK_WIDGET(w->arrow_btn), FALSE);

            w->check = GTK_CHECK_BUTTON(gtk_check_button_new());
            w->icon = GTK_IMAGE(gtk_image_new());
            w->label = GTK_LABEL(gtk_label_new(""));
            gtk_label_set_xalign(w->label, 0.0f);
            gtk_label_set_ellipsize(w->label, PANGO_ELLIPSIZE_END);

            gtk_box_append(GTK_BOX(hbox), GTK_WIDGET(w->arrow_btn));
            gtk_box_append(GTK_BOX(hbox), GTK_WIDGET(w->check));
            gtk_box_append(GTK_BOX(hbox), GTK_WIDGET(w->icon));
            gtk_box_append(GTK_BOX(hbox), GTK_WIDGET(w->label));
            gtk_tree_expander_set_child(w->expander, hbox);
            gtk_list_item_set_child(list_item, GTK_WIDGET(w->expander));

            g_object_set_data_full(G_OBJECT(list_item), "oer-name-cell", w,
                                   +[](gpointer p) { delete static_cast<NameCellWidgets*>(p); });
        };
        g_signal_connect(factory, "setup", G_CALLBACK(on_name_setup), nullptr);

        auto on_name_bind = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer user_data) {
            using BindCtx = std::pair<AppWindow*, NameCellWidgets*>;
            auto* self = static_cast<AppWindow*>(user_data);
            auto* w = static_cast<NameCellWidgets*>(g_object_get_data(G_OBJECT(list_item), "oer-name-cell"));
            auto* row = GTK_TREE_LIST_ROW(gtk_list_item_get_item(list_item));
            gtk_tree_expander_set_list_row(w->expander, row);

            w->bound_row = GTK_TREE_LIST_ROW(g_object_ref(row));
            auto* item = OER_TREE_ITEM(gtk_tree_list_row_get_item(row));
            w->bound_item = item;
            auto node = oer_tree_item_get_node(item);

            if (node) {
                gtk_label_set_text(w->label, node->name.c_str());
            }
            sync_arrow_visual(w);

            auto on_arrow_clicked = +[](GtkButton*, gpointer cb_data) {
                auto* cw = static_cast<NameCellWidgets*>(cb_data);
                if (cw->bound_row && gtk_tree_list_row_is_expandable(cw->bound_row)) {
                    gboolean cur = gtk_tree_list_row_get_expanded(cw->bound_row);
                    gtk_tree_list_row_set_expanded(cw->bound_row, !cur);
                }
            };
            w->arrow_clicked_id = g_signal_connect(w->arrow_btn, "clicked",
                                                   G_CALLBACK(on_arrow_clicked), w);

            auto on_expanded_notify = +[](GObject*, GParamSpec*, gpointer cb_data) {
                sync_arrow_visual(static_cast<NameCellWidgets*>(cb_data));
            };
            w->row_expanded_id = g_signal_connect(w->bound_row, "notify::expanded",
                                                  G_CALLBACK(on_expanded_notify), w);

            self->suppress_check_cb_ = true;
            gtk_check_button_set_active(w->check, oer_tree_item_is_checked(item));
            self->suppress_check_cb_ = false;

            auto on_item_notify = +[](GObject* obj, GParamSpec*, gpointer cb_data) {
                auto* pair = static_cast<BindCtx*>(cb_data);
                pair->first->suppress_check_cb_ = true;
                gtk_check_button_set_active(pair->second->check, oer_tree_item_is_checked(OER_TREE_ITEM(obj)));
                pair->first->suppress_check_cb_ = false;
            };
            auto destroy_ctx = +[](gpointer p, GClosure*) { delete static_cast<BindCtx*>(p); };

            w->item_notify_id = g_signal_connect_data(
                item, "notify::checked", G_CALLBACK(on_item_notify),
                new BindCtx(self, w), destroy_ctx, static_cast<GConnectFlags>(0));

            auto on_check_toggled = +[](GtkCheckButton* btn, gpointer cb_data) {
                auto* ctx = static_cast<BindCtx*>(cb_data);
                if (ctx->first->suppress_check_cb_ || !ctx->second->bound_item) return;
                bool active = gtk_check_button_get_active(btn) != FALSE;
                oer_tree_item_set_checked_recursive(ctx->second->bound_item, active);
                oer_tree_item_sync_ancestors(ctx->second->bound_item);
                ctx->first->update_selection_summary();
            };

            w->check_toggled_id = g_signal_connect_data(
                w->check, "toggled", G_CALLBACK(on_check_toggled),
                new BindCtx(self, w), destroy_ctx, static_cast<GConnectFlags>(0));
        };
        g_signal_connect(factory, "bind", G_CALLBACK(on_name_bind), this);

        auto on_name_unbind = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer) {
            auto* w = static_cast<NameCellWidgets*>(g_object_get_data(G_OBJECT(list_item), "oer-name-cell"));
            if (!w) return;
            if (w->arrow_clicked_id != 0) {
                g_signal_handler_disconnect(w->arrow_btn, w->arrow_clicked_id);
                w->arrow_clicked_id = 0;
            }
            if (w->bound_row && w->row_expanded_id != 0) {
                g_signal_handler_disconnect(w->bound_row, w->row_expanded_id);
                w->row_expanded_id = 0;
            }
            if (w->check_toggled_id != 0) {
                g_signal_handler_disconnect(w->check, w->check_toggled_id);
                w->check_toggled_id = 0;
            }
            if (w->bound_item && w->item_notify_id != 0) {
                g_signal_handler_disconnect(w->bound_item, w->item_notify_id);
                w->item_notify_id = 0;
            }
            g_clear_object(&w->bound_row);
            g_clear_object(&w->bound_item);
            gtk_tree_expander_set_list_row(w->expander, nullptr);
        };
        g_signal_connect(factory, "unbind", G_CALLBACK(on_name_unbind), nullptr);

        GtkColumnViewColumn* col = gtk_column_view_column_new("Name", factory);
        gtk_column_view_column_set_expand(col, TRUE);
        gtk_column_view_column_set_resizable(col, TRUE);
        attach_clickable_sorter(col, 0);
        gtk_column_view_append_column(GTK_COLUMN_VIEW(column_view_), col);
        g_object_unref(col);
    }

    struct LiveTextCell {
        GtkLabel* label = nullptr;
        OerTreeItem* bound_item = nullptr;
        gulong stats_handler_id = 0;
        const std::function<std::string(const TreeNode&)>* extractor = nullptr;
    };

    auto add_text_column = [&](const char* title, int fixed_width, size_t col_idx,
                               std::function<std::string(const TreeNode&)> extractor,
                               bool live_stats_update = false) {
        auto* fn_heap = new std::function<std::string(const TreeNode&)>(std::move(extractor));
        GtkListItemFactory* factory = gtk_signal_list_item_factory_new();

        auto on_text_setup = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer) {
            GtkWidget* lbl = gtk_label_new("");
            gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
            gtk_label_set_ellipsize(GTK_LABEL(lbl), PANGO_ELLIPSIZE_END);
            gtk_list_item_set_child(list_item, lbl);
        };
        g_signal_connect(factory, "setup", G_CALLBACK(on_text_setup), nullptr);

        if (live_stats_update) {
            auto on_live_bind = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer user_data) {
                auto* fn = static_cast<std::function<std::string(const TreeNode&)>*>(user_data);
                auto* row = GTK_TREE_LIST_ROW(gtk_list_item_get_item(list_item));
                auto* item = OER_TREE_ITEM(gtk_tree_list_row_get_item(row));
                auto node = oer_tree_item_get_node(item);
                GtkWidget* lbl = gtk_list_item_get_child(list_item);
                if (node && fn) {
                    gtk_label_set_text(GTK_LABEL(lbl), (*fn)(*node).c_str());
                } else {
                    gtk_label_set_text(GTK_LABEL(lbl), "");
                }

                auto* cell = new LiveTextCell();
                cell->label = GTK_LABEL(lbl);
                cell->bound_item = item; // takes ownership of ref from get_item()
                cell->extractor = fn;

                auto on_stats_changed = +[](OerTreeItem* changed_item, gpointer cb_data) {
                    auto* c = static_cast<LiveTextCell*>(cb_data);
                    auto n = oer_tree_item_get_node(changed_item);
                    if (n && c->label && c->extractor) {
                        gtk_label_set_text(c->label, (*c->extractor)(*n).c_str());
                    }
                };
                cell->stats_handler_id = g_signal_connect(item, "stats-changed",
                                                          G_CALLBACK(on_stats_changed), cell);
                g_object_set_data(G_OBJECT(list_item), "oer-live-cell", cell);
            };

            auto on_live_unbind = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer) {
                auto* cell = static_cast<LiveTextCell*>(
                    g_object_steal_data(G_OBJECT(list_item), "oer-live-cell"));
                if (!cell) return;
                if (cell->bound_item && cell->stats_handler_id != 0) {
                    g_signal_handler_disconnect(cell->bound_item, cell->stats_handler_id);
                    cell->stats_handler_id = 0;
                }
                g_clear_object(&cell->bound_item);
                delete cell;
            };

            auto free_fn = +[](gpointer p, GClosure*) {
                delete static_cast<std::function<std::string(const TreeNode&)>*>(p);
            };
            g_signal_connect_data(factory, "bind", G_CALLBACK(on_live_bind), fn_heap,
                                  free_fn, static_cast<GConnectFlags>(0));
            g_signal_connect(factory, "unbind", G_CALLBACK(on_live_unbind), nullptr);
        } else {
            auto on_static_bind = +[](GtkListItemFactory*, GtkListItem* list_item, gpointer user_data) {
                auto* fn = static_cast<std::function<std::string(const TreeNode&)>*>(user_data);
                auto* row = GTK_TREE_LIST_ROW(gtk_list_item_get_item(list_item));
                auto* item = OER_TREE_ITEM(gtk_tree_list_row_get_item(row));
                auto node = oer_tree_item_get_node(item);
                GtkWidget* lbl = gtk_list_item_get_child(list_item);
                if (node && fn) {
                    gtk_label_set_text(GTK_LABEL(lbl), (*fn)(*node).c_str());
                } else {
                    gtk_label_set_text(GTK_LABEL(lbl), "");
                }
                g_object_unref(item);
            };
            auto free_fn = +[](gpointer p, GClosure*) {
                delete static_cast<std::function<std::string(const TreeNode&)>*>(p);
            };
            g_signal_connect_data(factory, "bind", G_CALLBACK(on_static_bind), fn_heap,
                                  free_fn, static_cast<GConnectFlags>(0));
        }

        GtkColumnViewColumn* col = gtk_column_view_column_new(title, factory);
        if (fixed_width > 0) gtk_column_view_column_set_fixed_width(col, fixed_width);
        gtk_column_view_column_set_resizable(col, TRUE);
        attach_clickable_sorter(col, col_idx);
        gtk_column_view_append_column(GTK_COLUMN_VIEW(column_view_), col);
        g_object_unref(col);
    };

    // Compact, laptop-friendly default column widths (all resizable!)
    add_text_column("Size", 115, 1, [](const TreeNode& n) -> std::string {
        if (n.is_directory) {
            return format_bytes(n.total_size) + " (" + std::to_string(n.file_count) + ")";
        }
        return n.file ? format_bytes(n.file->size_bytes) : "";
    }, true);

    add_text_column("Inode", 85, 2, [](const TreeNode& n) -> std::string {
        if (n.is_directory || !n.file) return "";
        return (n.file->inode > 0) ? std::to_string(n.file->inode) : "—";
    });

    add_text_column("Type", 165, 3, [](const TreeNode& n) -> std::string {
        if (n.is_directory) return "Folder";
        return n.file ? n.file->detected_type : "";
    });

    add_text_column("Source", 125, 4, [](const TreeNode& n) -> std::string {
        if (n.is_directory) return "";
        return n.file ? recovery_source_name(n.file->source) : "";
    });

    add_text_column("Status", 155, 5, [](const TreeNode& n) -> std::string {
        if (n.is_directory) return "";
        return n.file ? status_for_file(*n.file) : "";
    });

    add_text_column("Date", 140, 6, [](const TreeNode& n) -> std::string {
        if (n.is_directory || !n.file) return "";
        uint64_t ts = n.file->dtime ? n.file->dtime : n.file->mtime;
        return format_unix_time(ts);
    });

    GtkSorter* view_sorter = gtk_column_view_get_sorter(GTK_COLUMN_VIEW(column_view_));
    g_signal_connect_swapped(view_sorter, "changed",
                             G_CALLBACK(+[](AppWindow* self) { self->on_sort_changed(); }), this);
    gtk_column_view_sort_by_column(GTK_COLUMN_VIEW(column_view_), columns_[0], GTK_SORT_ASCENDING);

    GtkWidget* scroller = gtk_scrolled_window_new();
    gtk_scrolled_window_set_has_frame(GTK_SCROLLED_WINDOW(scroller), TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroller), column_view_);
    gtk_widget_set_vexpand(scroller, TRUE);
    gtk_widget_set_hexpand(scroller, TRUE);

    // --- Collapsible Tabbed Inspector (Preview Tab + Hex View Tab) ---
    inspector_panel_ = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_visible(inspector_panel_, FALSE);

    inspector_notebook_ = gtk_notebook_new();
    gtk_widget_set_vexpand(inspector_notebook_, TRUE);
    gtk_widget_set_hexpand(inspector_notebook_, TRUE);
    g_signal_connect_swapped(inspector_notebook_, "switch-page",
                             G_CALLBACK(+[](AppWindow* self, GtkWidget*, guint) {
                                 post_to_ui([self]() { self->update_inspector_views(); });
                             }), this);
    gtk_box_append(GTK_BOX(inspector_panel_), inspector_notebook_);

    // Tab 1: Image & Text Preview
    GtkWidget* preview_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top(preview_page, 6);
    gtk_widget_set_margin_bottom(preview_page, 6);
    gtk_widget_set_margin_start(preview_page, 6);
    gtk_widget_set_margin_end(preview_page, 6);

    preview_info_label_ = gtk_label_new("Select a file to preview images or text.");
    gtk_label_set_xalign(GTK_LABEL(preview_info_label_), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(preview_info_label_), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(preview_info_label_, "oer-dim-label");
    gtk_box_append(GTK_BOX(preview_page), preview_info_label_);

    preview_stack_ = gtk_stack_new();
    gtk_widget_set_vexpand(preview_stack_, TRUE);
    gtk_widget_set_hexpand(preview_stack_, TRUE);
    gtk_widget_set_size_request(preview_stack_, -1, 190);
    gtk_box_append(GTK_BOX(preview_page), preview_stack_);

    // Stack child: "image"
    preview_picture_ = gtk_picture_new();
    gtk_picture_set_can_shrink(GTK_PICTURE(preview_picture_), TRUE);
    gtk_picture_set_content_fit(GTK_PICTURE(preview_picture_), GTK_CONTENT_FIT_CONTAIN);
    gtk_stack_add_named(GTK_STACK(preview_stack_), preview_picture_, "image");

    // Stack child: "text"
    preview_text_view_ = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(preview_text_view_), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(preview_text_view_), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(preview_text_view_), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(preview_text_view_), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(preview_text_view_), 6);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(preview_text_view_), 4);
    gtk_widget_add_css_class(preview_text_view_, "oer-mono-view");
    GtkWidget* ptxt_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_has_frame(GTK_SCROLLED_WINDOW(ptxt_scroll), TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(ptxt_scroll), preview_text_view_);
    gtk_stack_add_named(GTK_STACK(preview_stack_), ptxt_scroll, "text");

    // Stack child: "meta"
    preview_meta_label_ = gtk_label_new("Select a file in the tree to inspect.");
    gtk_label_set_xalign(GTK_LABEL(preview_meta_label_), 0.0f);
    gtk_label_set_yalign(GTK_LABEL(preview_meta_label_), 0.0f);
    gtk_label_set_selectable(GTK_LABEL(preview_meta_label_), TRUE);
    gtk_label_set_wrap(GTK_LABEL(preview_meta_label_), TRUE);
    gtk_widget_set_margin_top(preview_meta_label_, 6);
    gtk_widget_set_margin_start(preview_meta_label_, 6);
    gtk_stack_add_named(GTK_STACK(preview_stack_), preview_meta_label_, "meta");

    gtk_notebook_append_page(GTK_NOTEBOOK(inspector_notebook_), preview_page, gtk_label_new("Preview"));

    // Tab 2: 64-bit Hex View
    GtkWidget* hex_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top(hex_page, 6);
    gtk_widget_set_margin_bottom(hex_page, 6);
    gtk_widget_set_margin_start(hex_page, 6);
    gtk_widget_set_margin_end(hex_page, 6);

    GtkWidget* hex_toolbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(hex_page), hex_toolbar);

    hex_info_label_ = gtk_label_new("Select a file to view raw hex.");
    gtk_label_set_xalign(GTK_LABEL(hex_info_label_), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(hex_info_label_), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(hex_info_label_, TRUE);
    gtk_box_append(GTK_BOX(hex_toolbar), hex_info_label_);

    hex_start_btn_ = gtk_button_new_with_label("|<");
    gtk_widget_set_tooltip_text(hex_start_btn_, "Jump to start (offset 0)");
    g_signal_connect_swapped(hex_start_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) { self->on_hex_jump(0); }), this);
    gtk_box_append(GTK_BOX(hex_toolbar), hex_start_btn_);

    hex_prev_btn_ = gtk_button_new_with_label("< 4 KB");
    g_signal_connect_swapped(hex_prev_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 uint64_t next = (self->hex_offset_ >= 4096) ? (self->hex_offset_ - 4096) : 0;
                                 self->on_hex_jump(next);
                             }), this);
    gtk_box_append(GTK_BOX(hex_toolbar), hex_prev_btn_);

    hex_next_btn_ = gtk_button_new_with_label("4 KB >");
    g_signal_connect_swapped(hex_next_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 self->on_hex_jump(self->hex_offset_ + 4096);
                             }), this);
    gtk_box_append(GTK_BOX(hex_toolbar), hex_next_btn_);

    hex_tail_btn_ = gtk_button_new_with_label(">|");
    gtk_widget_set_tooltip_text(hex_tail_btn_, "Jump to end (last 4 KB / footer)");
    g_signal_connect_swapped(hex_tail_btn_, "clicked",
                             G_CALLBACK(+[](AppWindow* self) {
                                 if (!self->active_file_) return;
                                 uint64_t sz = self->active_file_->size_bytes;
                                 uint64_t tail = (sz > 4096) ? ((sz - 4096) & ~15ULL) : 0;
                                 self->on_hex_jump(tail);
                             }), this);
    gtk_box_append(GTK_BOX(hex_toolbar), hex_tail_btn_);

    hex_goto_entry_ = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(hex_goto_entry_), "Offset (0x...)");
    gtk_widget_set_size_request(hex_goto_entry_, 135, -1);
    g_signal_connect_swapped(hex_goto_entry_, "activate",
                             G_CALLBACK(+[](AppWindow* self) { self->on_hex_goto_entered(); }), this);
    gtk_box_append(GTK_BOX(hex_toolbar), hex_goto_entry_);

    hex_text_view_ = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(hex_text_view_), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(hex_text_view_), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(hex_text_view_), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(hex_text_view_), GTK_WRAP_NONE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(hex_text_view_), 6);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(hex_text_view_), 4);
    gtk_widget_add_css_class(hex_text_view_, "oer-mono-view");

    GtkWidget* hex_scroller = gtk_scrolled_window_new();
    gtk_scrolled_window_set_has_frame(GTK_SCROLLED_WINDOW(hex_scroller), TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(hex_scroller), hex_text_view_);
    gtk_widget_set_vexpand(hex_scroller, TRUE);
    gtk_widget_set_hexpand(hex_scroller, TRUE);
    gtk_widget_set_size_request(hex_scroller, -1, 190);
    gtk_box_append(GTK_BOX(hex_page), hex_scroller);

    gtk_notebook_append_page(GTK_NOTEBOOK(inspector_notebook_), hex_page, gtk_label_new("Hex View"));

    main_paned_ = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    gtk_paned_set_start_child(GTK_PANED(main_paned_), scroller);
    gtk_paned_set_resize_start_child(GTK_PANED(main_paned_), TRUE);
    gtk_paned_set_shrink_start_child(GTK_PANED(main_paned_), FALSE);
    gtk_paned_set_end_child(GTK_PANED(main_paned_), inspector_panel_);
    gtk_paned_set_resize_end_child(GTK_PANED(main_paned_), FALSE);
    gtk_paned_set_shrink_end_child(GTK_PANED(main_paned_), FALSE);
    gtk_widget_set_vexpand(main_paned_, TRUE);
    gtk_widget_set_hexpand(main_paned_, TRUE);
    gtk_box_append(GTK_BOX(root_vbox), main_paned_);

    // --- Row 4: Selected File Details Strip ---
    details_label_ = gtk_label_new("Select a source drive or open an image via File → Open Disk Image, then click Scan.");
    gtk_label_set_xalign(GTK_LABEL(details_label_), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(details_label_), PANGO_ELLIPSIZE_MIDDLE);
    gtk_widget_add_css_class(details_label_, "oer-dim-label");
    gtk_box_append(GTK_BOX(root_vbox), details_label_);

    // --- Row 5: Status & Progress Bar ---
    GtkWidget* bottom_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(root_vbox), bottom_bar);

    status_label_ = gtk_label_new("Ready (read-only low-level disk access).");
    gtk_label_set_xalign(GTK_LABEL(status_label_), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(status_label_), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(status_label_, TRUE);
    gtk_box_append(GTK_BOX(bottom_bar), status_label_);

    progress_bar_ = gtk_progress_bar_new();
    gtk_widget_set_size_request(progress_bar_, 220, -1);
    gtk_progress_bar_set_show_text(GTK_PROGRESS_BAR(progress_bar_), TRUE);
    gtk_box_append(GTK_BOX(bottom_bar), progress_bar_);
}

std::string AppWindow::selected_source_path() const {
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(device_dropdown_));
    if (!custom_image_path_.empty()) {
        if (sel == 0) return custom_image_path_;
        if (sel - 1 < devices_.size()) return devices_[sel - 1].path;
    } else if (sel < devices_.size()) {
        return devices_[sel].path;
    }
    return "";
}

ReadToleranceOptions AppWindow::current_tolerance_options() const {
    ReadToleranceOptions opts;
    opts.enabled = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_bad_sector_tol_)) != FALSE;
    int idx = std::clamp(static_cast<int>(std::lround(gtk_range_get_value(GTK_RANGE(opt_skip_scale_)))), 0, 5);
    opts.skip_size_bytes = kSkipSizes[idx];
    opts.retries = static_cast<uint32_t>(std::max(0, gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(opt_retries_spin_))));
    return opts;
}

ActiveFilters AppWindow::current_filters() const {
    ActiveFilters flt;
    const char* q = gtk_editable_get_text(GTK_EDITABLE(search_entry_));
    flt.query_lower = q ? to_lower(q) : "";
    flt.category_index = static_cast<int>(gtk_drop_down_get_selected(GTK_DROP_DOWN(category_dropdown_)));
    flt.good_only = gtk_check_button_get_active(GTK_CHECK_BUTTON(flt_good_only_)) != FALSE;
    flt.large_only = gtk_check_button_get_active(GTK_CHECK_BUTTON(flt_large_only_)) != FALSE;
    flt.extensionless_only = gtk_check_button_get_active(GTK_CHECK_BUTTON(flt_noext_only_)) != FALSE;
    flt.show_existing = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_live_files_)) != FALSE;
    return flt;
}

void AppWindow::on_skip_slider_changed() {
    int idx = std::clamp(static_cast<int>(std::lround(gtk_range_get_value(GTK_RANGE(opt_skip_scale_)))), 0, 5);
    std::string lbl = std::string("Skip size on read error: ") + kSkipLabels[idx];
    gtk_label_set_text(GTK_LABEL(opt_skip_label_), lbl.c_str());
}

void AppWindow::on_sort_changed() {
    GtkColumnViewSorter* sorter = GTK_COLUMN_VIEW_SORTER(
        gtk_column_view_get_sorter(GTK_COLUMN_VIEW(column_view_)));
    if (!sorter) return;

    GtkColumnViewColumn* primary = gtk_column_view_sorter_get_primary_sort_column(sorter);
    GtkSortType order = gtk_column_view_sorter_get_primary_sort_order(sorter);

    SortColumn new_col = SortColumn::Name;
    for (size_t i = 0; i < columns_.size(); ++i) {
        if (columns_[i] == primary) {
            new_col = static_cast<SortColumn>(i);
            break;
        }
    }
    sort_state_.column = new_col;
    sort_state_.ascending = (order == GTK_SORT_ASCENDING);

    resort_all_stores();
}

void AppWindow::resort_all_stores() {
    std::unordered_set<std::string> expanded_paths;
    if (tree_model_) {
        guint n = g_list_model_get_n_items(G_LIST_MODEL(tree_model_));
        for (guint i = 0; i < n; ++i) {
            GtkTreeListRow* row = gtk_tree_list_model_get_row(tree_model_, i);
            if (row) {
                if (gtk_tree_list_row_get_expanded(row)) {
                    auto* item = OER_TREE_ITEM(gtk_tree_list_row_get_item(row));
                    auto node = oer_tree_item_get_node(item);
                    if (node && node->is_directory) {
                        expanded_paths.insert(node->full_path);
                    }
                    g_object_unref(item);
                }
                g_object_unref(row);
            }
        }
    }

    sort_store_recursive(root_store_, &sort_state_);

    if (tree_model_ && !expanded_paths.empty()) {
        guint i = 0;
        while (i < g_list_model_get_n_items(G_LIST_MODEL(tree_model_))) {
            GtkTreeListRow* row = gtk_tree_list_model_get_row(tree_model_, i);
            if (row) {
                if (gtk_tree_list_row_is_expandable(row) && !gtk_tree_list_row_get_expanded(row)) {
                    auto* item = OER_TREE_ITEM(gtk_tree_list_row_get_item(row));
                    auto node = oer_tree_item_get_node(item);
                    if (node && expanded_paths.count(node->full_path)) {
                        gtk_tree_list_row_set_expanded(row, TRUE);
                    }
                    g_object_unref(item);
                }
                g_object_unref(row);
            }
            ++i;
        }
    }
}

void AppWindow::refresh_devices() {
    devices_ = enumerate_block_devices();
    GtkStringList* list = gtk_string_list_new(nullptr);

    if (!custom_image_path_.empty()) {
        std::string entry = "[Image] " + custom_image_path_;
        gtk_string_list_append(list, entry.c_str());
    }
    for (const auto& d : devices_) {
        gtk_string_list_append(list, d.display_label().c_str());
    }
    if (g_list_model_get_n_items(G_LIST_MODEL(list)) == 0) {
        gtk_string_list_append(list, "No drives found — use File → Open Disk Image...");
    }

    gtk_drop_down_set_model(GTK_DROP_DOWN(device_dropdown_), G_LIST_MODEL(list));
    g_object_unref(list);
}

void AppWindow::set_custom_image_path(const std::string& path) {
    custom_image_path_ = path;
    refresh_devices();
    gtk_drop_down_set_selected(GTK_DROP_DOWN(device_dropdown_), 0);
}

void AppWindow::on_open_image_clicked() {
    GtkFileDialog* dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Open Disk or Partition Image");
    gtk_file_dialog_open(dlg, GTK_WINDOW(window_), nullptr,
        +[](GObject* source, GAsyncResult* res, gpointer user_data) {
            auto* self = static_cast<AppWindow*>(user_data);
            GError* err = nullptr;
            GFile* file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source), res, &err);
            if (file) {
                char* p = g_file_get_path(file);
                if (p) {
                    self->set_custom_image_path(p);
                    g_free(p);
                }
                g_object_unref(file);
            }
            if (err) g_error_free(err);
        }, this);
    g_object_unref(dlg);
}

void AppWindow::insert_live_file_into_tree(const RecoveredFile& f,
                                           std::unordered_set<OerTreeItem*>* dirty_dirs) {
    auto parts = split_path_components(f.full_path);
    if (parts.empty()) return;

    GListStore* target_store = root_store_;
    OerTreeItem* parent_item = nullptr;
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

            OerTreeItem* dir_item = oer_tree_item_new(dir_node, parent_item);
            g_list_store_insert_sorted(target_store, dir_item, compare_tree_items, &sort_state_);
            live_dir_items_[cur_path] = dir_item;
            parent_item = dir_item;
            target_store = oer_tree_item_get_children(dir_item);
        } else {
            parent_item = it->second;
            auto dn = oer_tree_item_get_node(parent_item);
            if (dn) {
                dn->file_count += 1;
                dn->total_size += f.size_bytes;
                if (dirty_dirs) {
                    dirty_dirs->insert(parent_item);
                }
            }
            target_store = oer_tree_item_get_children(parent_item);
        }
    }

    auto file_node = std::make_shared<TreeNode>();
    file_node->name = parts.back();
    file_node->full_path = cur_path + "/" + parts.back();
    file_node->is_directory = false;
    file_node->file_count = 1;
    file_node->total_size = f.size_bytes;
    file_node->file = std::make_shared<RecoveredFile>(f);

    OerTreeItem* file_item = oer_tree_item_new(file_node, parent_item);
    g_list_store_insert_sorted(target_store, file_item, compare_tree_items, &sort_state_);
    g_object_unref(file_item);
}

void AppWindow::rebuild_live_tree_filtered() {
    cancel_expand_job();
    g_list_store_remove_all(root_store_);
    for (auto& [k, item] : live_dir_items_) {
        if (item) g_object_unref(item);
    }
    live_dir_items_.clear();

    ActiveFilters flt = current_filters();
    for (const auto& f : live_discovered_files_) {
        if (file_matches_filters(f, flt)) {
            insert_live_file_into_tree(f);
        }
    }
    if (sort_state_.column == SortColumn::Size) {
        resort_all_stores();
    }
    if (flt.query_lower.size() >= 2) {
        on_expand_all(true, 150);
    }
}

void AppWindow::flush_live_discovered_files() {
    std::vector<RecoveredFile> batch;
    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        if (pending_live_files_.empty()) return;
        constexpr size_t kMaxPerTick = 200;
        if (pending_live_files_.size() <= kMaxPerTick) {
            batch.swap(pending_live_files_);
        } else {
            batch.assign(std::make_move_iterator(pending_live_files_.begin()),
                         std::make_move_iterator(pending_live_files_.begin() + kMaxPerTick));
            pending_live_files_.erase(pending_live_files_.begin(),
                                      pending_live_files_.begin() + kMaxPerTick);
        }
    }

    ActiveFilters flt = current_filters();
    bool inserted_any = false;
    std::unordered_set<OerTreeItem*> dirty_dirs;
    for (auto& f : batch) {
        if (file_matches_filters(f, flt)) {
            insert_live_file_into_tree(f, &dirty_dirs);
            inserted_any = true;
        }
        live_discovered_files_.push_back(std::move(f));
    }

    // Notify visible folder/partition rows once per flush tick so the Size column updates live
    for (OerTreeItem* dir : dirty_dirs) {
        oer_tree_item_notify_stats_changed(dir);
    }

    if (inserted_any && sort_state_.column == SortColumn::Size) {
        resort_all_stores();
    }
    if (inserted_any && flt.query_lower.size() >= 2 && expand_idle_id_ == 0) {
        on_expand_all(true, 150);
    }
}

void AppWindow::on_scan_clicked() {
    if (busy_.load()) return;

    std::string target_path = selected_source_path();
    if (target_path.empty()) {
        show_message_dialog("No Source Selected",
                            "Select a drive/partition or use File → Open Disk Image first.");
        return;
    }

    std::string open_err;
    auto dev = BlockDevice::open(target_path, open_err);
    if (!dev) {
        show_message_dialog("Cannot Open Source Device", open_err);
        return;
    }

    ScanOptions opts;
    opts.scan_ext4_metadata = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_fs_meta_)) != FALSE;
    opts.scan_ext4_journal = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_ext4_journal_)) != FALSE;
    opts.scan_raw_carve = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_raw_carve_)) != FALSE;
    opts.detect_text_without_ext = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_text_noext_)) != FALSE;
    opts.include_live_files = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_live_files_)) != FALSE;
    opts.read_tolerance = current_tolerance_options();

    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);
    update_controls_state();

    g_list_store_remove_all(root_store_);
    for (auto& [k, item] : live_dir_items_) {
        if (item) g_object_unref(item);
    }
    live_dir_items_.clear();
    live_discovered_files_.clear();
    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        pending_live_files_.clear();
    }

    if (live_flush_timer_id_ != 0) {
        g_source_remove(live_flush_timer_id_);
    }
    live_flush_timer_id_ = g_timeout_add(150, +[](gpointer user_data) -> gboolean {
        auto* self = static_cast<AppWindow*>(user_data);
        self->flush_live_discovered_files();
        return self->busy_.load() ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
    }, this);

    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 0.0);
    gtk_label_set_text(GTK_LABEL(status_label_), ("Scanning " + target_path + "...").c_str());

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
                gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_),
                                              std::clamp(copy.fraction, 0.0, 1.0));
                std::string msg = copy.phase + "  (" + format_bytes(copy.bytes_scanned) +
                                  " / " + format_bytes(copy.total_bytes) +
                                  " • " + std::to_string(copy.files_found) + " found";
                if (copy.bad_regions_skipped > 0) {
                    msg += " • " + std::to_string(copy.bad_regions_skipped) + " bad skipped";
                }
                msg += ")";
                gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
            });
        };

        auto file_cb = [&](const RecoveredFile& f) {
            std::lock_guard<std::mutex> lock(live_mutex_);
            pending_live_files_.push_back(f);
        };

        auto result = std::make_shared<ScanResult>(
            RecoveryEngine::scan(dev, opts, progress_cb, cancel_flag_, file_cb));

        post_to_ui([this, result, target_path]() {
            if (live_flush_timer_id_ != 0) {
                g_source_remove(live_flush_timer_id_);
                live_flush_timer_id_ = 0;
            }
            for (auto& [k, item] : live_dir_items_) {
                if (item) g_object_unref(item);
            }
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

            std::string summary = result->cancelled ? "Scan cancelled — " : "Scan complete — ";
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
            gtk_label_set_text(GTK_LABEL(status_label_), summary.c_str());
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 1.0);
        });
    });
}

void AppWindow::on_stop_clicked() {
    cancel_flag_.store(true);
    gtk_label_set_text(GTK_LABEL(status_label_), "Cancelling operation...");
}

void AppWindow::on_clone_drive_clicked() {
    if (busy_.load()) return;

    std::string src = selected_source_path();
    if (src.empty()) {
        show_message_dialog("No Source Selected",
                            "Select the source drive or partition you want to clone first.");
        return;
    }

    GtkFileDialog* dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Clone Drive to Raw Image (.img)");
    gtk_file_dialog_set_initial_name(dlg, "disk_clone.img");

    auto* src_copy = new std::pair<AppWindow*, std::string>(this, src);
    gtk_file_dialog_save(dlg, GTK_WINDOW(window_), nullptr,
        +[](GObject* source, GAsyncResult* res, gpointer user_data) {
            auto* ctx = static_cast<std::pair<AppWindow*, std::string>*>(user_data);
            AppWindow* self = ctx->first;
            std::string src_path = ctx->second;
            delete ctx;

            GError* err = nullptr;
            GFile* file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source), res, &err);
            if (file) {
                char* p = g_file_get_path(file);
                if (p) {
                    std::string dest(p);
                    g_free(p);
                    std::string parent_dir = path_to_utf8(utf8_path(dest).parent_path());
                    if (!parent_dir.empty() && is_same_underlying_device(src_path, parent_dir)) {
                        self->show_message_dialog(
                            "Unsafe Clone Destination Blocked",
                            "Cannot clone '" + src_path + "' onto a folder located on the SAME drive/partition!\n\n"
                            "Choose a destination on a different drive with enough free space.");
                    } else {
                        self->start_clone_to(src_path, dest);
                    }
                }
                g_object_unref(file);
            }
            if (err) g_error_free(err);
        }, src_copy);
    g_object_unref(dlg);
}

void AppWindow::start_clone_to(const std::string& source_path, const std::string& dest_img) {
    std::string open_err;
    auto dev = BlockDevice::open(source_path, open_err);
    if (!dev) {
        show_message_dialog("Cannot Open Source Device", open_err);
        return;
    }

    ReadToleranceOptions tol = current_tolerance_options();
    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);
    update_controls_state();

    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 0.0);
    gtk_label_set_text(GTK_LABEL(status_label_), ("Cloning " + source_path + " → " + dest_img + "...").c_str());

    worker_ = std::thread([this, dev, source_path, dest_img, tol]() {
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
                gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_),
                                              std::clamp(copy.fraction, 0.0, 1.0));
                char spd[32];
                std::snprintf(spd, sizeof(spd), "%.1f MB/s", copy.speed_mb_s);
                std::string msg = "Cloning: " + format_bytes(copy.bytes_cloned) + " / " +
                                  format_bytes(copy.total_bytes) + " (" + spd + ")";
                if (copy.bad_regions_skipped > 0) {
                    msg += " • Bad regions skipped: " + std::to_string(copy.bad_regions_skipped) +
                           " (" + format_bytes(copy.unreadable_bytes) + " zero-filled)";
                }
                gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
            });
        };

        CloneSummary sum = RecoveryEngine::clone_device_to_image(dev, dest_img, tol, cb, cancel_flag_);

        post_to_ui([this, sum, dest_img]() {
            busy_.store(false);
            update_controls_state();
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 1.0);

            if (!sum.error_message.empty()) {
                show_message_dialog("Drive Clone Failed", sum.error_message);
                gtk_label_set_text(GTK_LABEL(status_label_), "Drive clone failed.");
                return;
            }

            std::string body = "Destination image: " + dest_img + "\n\n" +
                               "Total written: " + format_bytes(sum.bytes_written) + "\n" +
                               "Bad regions skipped: " + std::to_string(sum.bad_regions_skipped) +
                               " (" + format_bytes(sum.unreadable_bytes) + " zero-filled)\n\n" +
                               "You can now select this image via File → Open Disk Image to scan safely without touching the failing hardware again.";
            gtk_label_set_text(GTK_LABEL(status_label_),
                               ("Clone finished: " + format_bytes(sum.bytes_written) + " → " + dest_img).c_str());
            show_message_dialog(sum.cancelled ? "Drive Clone Cancelled" : "Drive Clone Complete", body);
        });
    });
}

void AppWindow::on_export_csv_clicked() {
    if (busy_.load() || !scan_result_) return;

    GtkFileDialog* dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Export File List Report (CSV)");
    gtk_file_dialog_set_initial_name(dlg, "recovery_report.csv");

    gtk_file_dialog_save(dlg, GTK_WINDOW(window_), nullptr,
        +[](GObject* source, GAsyncResult* res, gpointer user_data) {
            auto* self = static_cast<AppWindow*>(user_data);
            GError* err = nullptr;
            GFile* file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source), res, &err);
            if (file) {
                char* p = g_file_get_path(file);
                if (p) {
                    std::string out_path(p);
                    g_free(p);
                    std::string csv_err;
                    if (RecoveryEngine::export_scan_report_csv(*self->scan_result_, out_path, csv_err)) {
                        gtk_label_set_text(GTK_LABEL(self->status_label_),
                                           ("Exported CSV report to " + out_path).c_str());
                    } else {
                        self->show_message_dialog("CSV Export Failed", csv_err);
                    }
                }
                g_object_unref(file);
            }
            if (err) g_error_free(err);
        }, this);
    g_object_unref(dlg);
}

void AppWindow::on_save_scan_clicked() {
    if (busy_.load() || !scan_result_) return;

    GtkFileDialog* dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Save Scan Results");
    gtk_file_dialog_set_initial_name(dlg, "scan_results.lwscan");

    gtk_file_dialog_save(dlg, GTK_WINDOW(window_), nullptr,
        +[](GObject* source, GAsyncResult* res, gpointer user_data) {
            auto* self = static_cast<AppWindow*>(user_data);
            GError* err = nullptr;
            GFile* file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source), res, &err);
            if (file) {
                char* p = g_file_get_path(file);
                if (p) {
                    std::string out_path(p);
                    g_free(p);
                    std::string save_err;
                    if (save_scan_session(*self->scan_result_, out_path, save_err)) {
                        self->results_saved_ = true;
                        gtk_label_set_text(GTK_LABEL(self->status_label_),
                                           ("Saved " + std::to_string(self->scan_result_->files.size()) +
                                            " scan results to " + out_path).c_str());
                    } else {
                        self->show_message_dialog("Failed to Save Scan Results", save_err);
                    }
                }
                g_object_unref(file);
            }
            if (err) g_error_free(err);
        }, this);
    g_object_unref(dlg);
}

void AppWindow::on_load_scan_clicked() {
    if (busy_.load()) return;

    GtkFileDialog* dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Load Saved Scan Results (.lwscan)");

    GtkFileFilter* filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Last Writes Scan Sessions (*.lwscan, *.oerscan)");
    gtk_file_filter_add_pattern(filter, "*.lwscan");
    gtk_file_filter_add_pattern(filter, "*.oerscan");
    GListStore* filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(filters, filter);
    GtkFileFilter* all_filter = gtk_file_filter_new();
    gtk_file_filter_set_name(all_filter, "All Files");
    gtk_file_filter_add_pattern(all_filter, "*");
    g_list_store_append(filters, all_filter);
    gtk_file_dialog_set_filters(dlg, G_LIST_MODEL(filters));
    g_object_unref(filter);
    g_object_unref(all_filter);
    g_object_unref(filters);

    gtk_file_dialog_open(dlg, GTK_WINDOW(window_), nullptr,
        +[](GObject* source, GAsyncResult* res, gpointer user_data) {
            auto* self = static_cast<AppWindow*>(user_data);
            GError* err = nullptr;
            GFile* file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source), res, &err);
            if (file) {
                char* p = g_file_get_path(file);
                if (p) {
                    std::string in_path(p);
                    g_free(p);

                    std::string load_err, warn_msg;
                    auto loaded = load_scan_session(in_path, load_err, warn_msg);
                    if (!loaded) {
                        self->show_message_dialog("Failed to Load Scan Results", load_err);
                    } else {
                        self->scan_result_ = loaded;
                        self->results_saved_ = true;
                        self->populate_tree_from_scan();
                        self->update_controls_state();
                        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(self->progress_bar_), 1.0);
                        std::string msg = "Loaded " + std::to_string(loaded->files.size()) +
                                          " item(s) from " + in_path +
                                          " (source: " + loaded->source_path + ")";
                        gtk_label_set_text(GTK_LABEL(self->status_label_), msg.c_str());
                        if (!warn_msg.empty()) {
                            self->show_message_dialog("Scan Results Loaded (Device Warning)", warn_msg);
                        }
                    }
                }
                g_object_unref(file);
            }
            if (err) g_error_free(err);
        }, this);
    g_object_unref(dlg);
}

void AppWindow::on_recover_clicked() {
    if (busy_.load() || !scan_result_) return;
    auto selected = collect_checked_files();
    if (selected.empty()) {
        show_message_dialog("No Files Selected",
                            "Check one or more files or folders in the tree before clicking Recover.");
        return;
    }

    if (!scan_result_->source_device || !scan_result_->source_device->is_open()) {
        show_message_dialog("Source Device Not Open",
                            "The source drive '" + scan_result_->source_path +
                            "' is not currently open. Run with sudo/Administrator privileges or reconnect the drive.");
        return;
    }

    GtkFileDialog* dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Choose Destination Folder for Recovered Files");
    gtk_file_dialog_select_folder(dlg, GTK_WINDOW(window_), nullptr,
        +[](GObject* source, GAsyncResult* res, gpointer user_data) {
            auto* self = static_cast<AppWindow*>(user_data);
            GError* err = nullptr;
            GFile* folder = gtk_file_dialog_select_folder_finish(GTK_FILE_DIALOG(source), res, &err);
            if (folder) {
                char* p = g_file_get_path(folder);
                if (p) {
                    std::string dest(p);
                    g_free(p);

                    if (self->scan_result_ && self->scan_result_->source_device &&
                        is_same_underlying_device(self->scan_result_->source_device->path(), dest)) {
                        GtkAlertDialog* warn = gtk_alert_dialog_new("%s", "Same-Drive Recovery Warning");
                        std::string detail =
                            "The folder '" + dest + "' resides on the SAME drive/partition (" +
                            self->scan_result_->source_device->path() + ") that you are recovering from.\n\n"
                            "Writing recovered files back onto the same drive can permanently overwrite "
                            "deleted data blocks before they are read.\n\n"
                            "Choose another storage medium, or force same-drive recovery at your own risk.";
                        gtk_alert_dialog_set_detail(warn, detail.c_str());
                        const char* buttons[] = {
                            "Choose Another Drive",
                            "Cancel",
                            "Force Same-Drive Recovery (At My Own Risk)",
                            nullptr
                        };
                        gtk_alert_dialog_set_buttons(warn, buttons);
                        gtk_alert_dialog_set_default_button(warn, 0);
                        gtk_alert_dialog_set_cancel_button(warn, 1);

                        auto* ctx = new std::pair<AppWindow*, std::string>(self, dest);
                        gtk_alert_dialog_choose(warn, GTK_WINDOW(self->window_), nullptr,
                            +[](GObject* src_obj, GAsyncResult* choice_res, gpointer cb_data) {
                                auto* c = static_cast<std::pair<AppWindow*, std::string>*>(cb_data);
                                AppWindow* win = c->first;
                                std::string target_dest = c->second;
                                delete c;
                                GError* cerr = nullptr;
                                int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src_obj), choice_res, &cerr);
                                if (cerr) {
                                    g_error_free(cerr);
                                    return;
                                }
                                if (choice == 0) {
                                    win->on_recover_clicked();
                                } else if (choice == 2) {
                                    win->start_recovery_to(target_dest);
                                }
                            }, ctx);
                        g_object_unref(warn);
                    } else {
                        self->start_recovery_to(dest);
                    }
                }
                g_object_unref(folder);
            }
            if (err) g_error_free(err);
        }, this);
    g_object_unref(dlg);
}

void AppWindow::start_recovery_to(const std::string& dest_dir) {
    auto selected = collect_checked_files();
    if (selected.empty() || !scan_result_) return;

    ReadToleranceOptions tol = current_tolerance_options();
    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);
    update_controls_state();

    auto scan_ref = scan_result_;
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 0.0);
    gtk_label_set_text(GTK_LABEL(status_label_), ("Recovering to " + dest_dir + "...").c_str());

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
                gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_),
                                              std::clamp(copy.fraction, 0.0, 1.0));
                std::string msg = "Recovering " + std::to_string(copy.files_done) + "/" +
                                  std::to_string(copy.files_total) + ": " + copy.current_file +
                                  " (" + format_bytes(copy.bytes_done) + " / " +
                                  format_bytes(copy.bytes_total) + ")";
                if (copy.bad_regions_skipped > 0) {
                    msg += " • " + std::to_string(copy.bad_regions_skipped) + " bad skipped";
                }
                gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
            });
        };

        RecoverySummary summary = RecoveryEngine::recover_files(
            *scan_ref, selected, dest_dir, cb, cancel_flag_, tol);

        post_to_ui([this, summary, dest_dir]() {
            busy_.store(false);
            update_controls_state();
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 1.0);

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
                    body += "  • " + summary.errors[i] + "\n";
                }
            }
            gtk_label_set_text(GTK_LABEL(status_label_),
                               ("Recovery finished: " + std::to_string(summary.recovered_files) +
                                " file(s) (" + format_bytes(summary.total_bytes_written) + ")").c_str());
            show_message_dialog(summary.cancelled ? "Recovery Cancelled" : "Recovery Complete", body);
        });
    });
}

void AppWindow::populate_tree_from_scan() {
    cancel_expand_job();
    g_list_store_remove_all(root_store_);
    if (!scan_result_ || !scan_result_->root) {
        update_selection_summary();
        return;
    }

    ActiveFilters flt = current_filters();
    populate_store_recursive(root_store_, scan_result_->root, nullptr, flt, &sort_state_);
    if (flt.query_lower.size() >= 2) {
        on_expand_all(true, 150);
    }
    update_selection_summary();
}

void AppWindow::on_filter_changed() {
    if (busy_.load()) {
        rebuild_live_tree_filtered();
        return;
    }
    populate_tree_from_scan();
}

void AppWindow::on_live_files_toggled() {
    if (!scan_result_) return;
    bool want = gtk_check_button_get_active(GTK_CHECK_BUTTON(opt_live_files_)) != FALSE;
    if (!want || scan_result_->live_files_loaded) {
        on_filter_changed();
        return;
    }
    if (busy_.load()) return;

    if (!scan_result_->source_device || !scan_result_->source_device->is_open()) {
        show_message_dialog("Source Device Not Open",
                            "Cannot load existing files because the source drive '" +
                            scan_result_->source_path + "' is not currently open.");
        gtk_check_button_set_active(GTK_CHECK_BUTTON(opt_live_files_), FALSE);
        return;
    }

    ReadToleranceOptions tol = current_tolerance_options();
    if (worker_.joinable()) worker_.join();
    cancel_flag_.store(false);
    busy_.store(true);
    update_controls_state();

    auto scan_ref = scan_result_;
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 0.0);
    gtk_label_set_text(GTK_LABEL(status_label_), "Loading existing (non-deleted) files (metadata-only pass)...");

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
                gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), frac);
                int pct = static_cast<int>(std::lround(frac * 100.0));
                std::string msg = copy.phase + "  (" + std::to_string(copy.files_found) +
                                  " found • " + std::to_string(pct) + "%)";
                gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
            });
        };

        size_t added = RecoveryEngine::load_existing_files(*scan_ref, tol, cb, cancel_flag_);

        post_to_ui([this, scan_ref, added]() {
            busy_.store(false);
            if (added > 0) results_saved_ = false;
            populate_tree_from_scan();
            update_controls_state();
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(progress_bar_), 1.0);
            std::string msg = cancel_flag_.load()
                ? ("Loading existing files cancelled (" + std::to_string(added) + " loaded).")
                : ("Loaded " + std::to_string(added) + " existing file(s) — total " +
                   std::to_string(scan_ref->files.size()) + " item(s).");
            gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
        });
    });
}

void AppWindow::on_select_all(bool checked) {
    guint n = g_list_model_get_n_items(G_LIST_MODEL(root_store_));
    for (guint i = 0; i < n; ++i) {
        auto* item = static_cast<OerTreeItem*>(g_list_model_get_item(G_LIST_MODEL(root_store_), i));
        oer_tree_item_set_checked_recursive(item, checked);
        g_object_unref(item);
    }
    update_selection_summary();
}

void AppWindow::cancel_expand_job() {
    if (expand_idle_id_ != 0) {
        g_source_remove(expand_idle_id_);
        expand_idle_id_ = 0;
    }
    expand_limit_ = 0;
}

bool AppWindow::step_expand_job() {
    if (!tree_model_) {
        expand_idle_id_ = 0;
        return false;
    }

    // Time-budgeted UI slice (<= 10 ms and <= 40 folder toggles per frame) so the
    // desktop & window remain 100% responsive even with tens of thousands of folders!
    auto slice_start = std::chrono::steady_clock::now();
    constexpr int kMaxTogglesPerSlice = 40;
    constexpr int kMaxRowsScannedPerSlice = 1500;
    int toggles = 0;
    int scanned = 0;
    const gboolean want = expand_target_state_ ? TRUE : FALSE;

    while (expand_cursor_ < g_list_model_get_n_items(G_LIST_MODEL(tree_model_))) {
        GtkTreeListRow* row = gtk_tree_list_model_get_row(tree_model_, expand_cursor_);
        ++expand_cursor_;
        ++scanned;

        if (row) {
            if (gtk_tree_list_row_is_expandable(row) &&
                gtk_tree_list_row_get_expanded(row) != want) {
                gtk_tree_list_row_set_expanded(row, want);
                ++toggles;
                ++expand_toggled_count_;
            }
            g_object_unref(row);
        }

        if (expand_limit_ > 0 && expand_toggled_count_ >= expand_limit_) {
            expand_idle_id_ = 0;
            expand_limit_ = 0;
            return false;
        }

        if (toggles >= kMaxTogglesPerSlice || scanned >= kMaxRowsScannedPerSlice) {
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - slice_start).count();
            if (elapsed_ms >= 10 || toggles >= kMaxTogglesPerSlice) {
                if (expand_limit_ == 0 && !busy_.load()) {
                    std::string msg = std::string(expand_target_state_ ? "Expanding folders... (" : "Collapsing folders... (") +
                                      std::to_string(expand_toggled_count_) + " processed)";
                    gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
                }
                return true; // yield to GTK event loop and continue next frame
            }
        }
    }

    if (expand_limit_ == 0 && !busy_.load() && expand_toggled_count_ > 0) {
        std::string msg = std::string(expand_target_state_ ? "Expanded " : "Collapsed ") +
                          std::to_string(expand_toggled_count_) + " folder(s).";
        gtk_label_set_text(GTK_LABEL(status_label_), msg.c_str());
    }
    expand_idle_id_ = 0;
    expand_limit_ = 0;
    return false;
}

void AppWindow::on_expand_all(bool expand, uint64_t max_folders) {
    cancel_expand_job();
    expand_limit_ = max_folders;
    expand_target_state_ = expand;
    expand_cursor_ = 0;
    expand_toggled_count_ = 0;

    // Fast path for Collapse All: collapsing from depth 0 hides all nested descendants immediately,
    // and running via g_idle_add guarantees zero UI freeze in either direction.
    expand_idle_id_ = g_idle_add(+[](gpointer user_data) -> gboolean {
        auto* self = static_cast<AppWindow*>(user_data);
        return self->step_expand_job() ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
    }, this);
}

std::vector<const RecoveredFile*> AppWindow::collect_checked_files() const {
    std::vector<const RecoveredFile*> out;
    collect_checked_recursive(root_store_, out);
    return out;
}

void AppWindow::update_selection_summary() {
    auto files = collect_checked_files();
    uint64_t total_bytes = 0;
    for (const auto* f : files) total_bytes += f->size_bytes;

    std::string text = std::to_string(files.size()) + " selected";
    if (!files.empty()) {
        text += " (" + format_bytes(total_bytes) + ")";
    }
    gtk_label_set_text(GTK_LABEL(selection_label_), text.c_str());
    gtk_widget_set_sensitive(recover_btn_, !busy_.load() && !files.empty());
}

void AppWindow::update_details_for_item(OerTreeItem* item) {
    if (!item) {
        active_file_.reset();
        gtk_label_set_text(GTK_LABEL(details_label_), "Click any file or folder in the tree to inspect details.");
        update_inspector_views();
        return;
    }
    auto node = oer_tree_item_get_node(item);
    if (!node) return;

    if (node->is_directory) {
        active_file_.reset();
        std::string s = "Folder: " + node->full_path + "   |   " +
                        std::to_string(node->file_count) + " item(s), " + format_bytes(node->total_size);
        gtk_label_set_text(GTK_LABEL(details_label_), s.c_str());
        update_inspector_views();
    } else if (node->file) {
        active_file_ = node->file;
        hex_offset_ = 0;
        const auto& f = *node->file;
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
        gtk_label_set_text(GTK_LABEL(details_label_), s.c_str());
        update_inspector_views();
    }
}

void AppWindow::on_inspector_toggle_changed() {
    bool show = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(inspector_toggle_btn_)) != FALSE;
    gtk_widget_set_visible(inspector_panel_, show ? TRUE : FALSE);
    if (show) {
        update_inspector_views();
    }
}

void AppWindow::update_inspector_views() {
    if (!inspector_panel_ || !gtk_widget_get_visible(inspector_panel_)) return;
    int page = gtk_notebook_get_current_page(GTK_NOTEBOOK(inspector_notebook_));
    if (page == 0) {
        update_preview_view();
    } else {
        update_hex_view();
    }
}

void AppWindow::update_preview_view() {
    if (!active_file_) {
        gtk_label_set_text(GTK_LABEL(preview_info_label_), "Select a file to preview.");
        gtk_label_set_text(GTK_LABEL(preview_meta_label_), "Select a file in the tree to preview images, text, or metadata.");
        gtk_stack_set_visible_child_name(GTK_STACK(preview_stack_), "meta");
        return;
    }

    const auto& f = *active_file_;
    if (!f.has_data || !scan_result_ || !scan_result_->source_device || !scan_result_->source_device->is_open()) {
        gtk_label_set_text(GTK_LABEL(preview_info_label_), (f.name + " — Preview unavailable").c_str());
        std::string m = "File: " + f.full_path + "\nType: " + f.detected_type +
                        "\nSize: " + format_bytes(f.size_bytes) +
                        "\nStatus: " + status_for_file(f) +
                        "\n\n(No data blocks available or source device is not currently open.)";
        gtk_label_set_text(GTK_LABEL(preview_meta_label_), m.c_str());
        gtk_stack_set_visible_child_name(GTK_STACK(preview_stack_), "meta");
        return;
    }

    // 1. Live Image Preview (PNG / JPEG / GIF / WebP / BMP / TIFF / ICO / SVG, <= 24 MiB)
    constexpr uint64_t kMaxImagePreview = 24ULL * 1024 * 1024;
    if (f.category == FileCategory::Images && f.size_bytes > 0 && f.size_bytes <= kMaxImagePreview) {
        std::vector<uint8_t> img_bytes(static_cast<size_t>(f.size_bytes));
        size_t got = RecoveryEngine::read_file_slice(*scan_result_, f, 0, img_bytes.data(), img_bytes.size());
        if (got > 0) {
            GBytes* gb = g_bytes_new(img_bytes.data(), got);
            GError* gerr = nullptr;
            GdkTexture* tex = gdk_texture_new_from_bytes(gb, &gerr);
            g_bytes_unref(gb);
            if (tex) {
                int w = gdk_texture_get_width(tex);
                int h = gdk_texture_get_height(tex);
                gtk_picture_set_paintable(GTK_PICTURE(preview_picture_), GDK_PAINTABLE(tex));
                g_object_unref(tex);
                gtk_label_set_text(GTK_LABEL(preview_info_label_),
                                   (f.name + "  (" + std::to_string(w) + " × " + std::to_string(h) +
                                    " • " + format_bytes(f.size_bytes) + ")").c_str());
                gtk_stack_set_visible_child_name(GTK_STACK(preview_stack_), "image");
                return;
            }
            if (gerr) g_error_free(gerr);
        }
    }

    // 2. Live Text / Script / JSON / XML Preview (first 64 KiB)
    constexpr size_t kMaxTextPreview = 64 * 1024;
    std::vector<uint8_t> buf(std::min<size_t>(kMaxTextPreview, static_cast<size_t>(std::min<uint64_t>(f.size_bytes, kMaxTextPreview))));
    size_t got = buf.empty() ? 0 : RecoveryEngine::read_file_slice(*scan_result_, f, 0, buf.data(), buf.size());
    bool looks_text = (f.category == FileCategory::ScriptsAndText) ||
                      (got > 0 && is_plausible_text_block(buf.data(), std::min<size_t>(got, 4096)));

    if (looks_text && got > 0) {
        char* safe_utf8 = g_utf8_make_valid(reinterpret_cast<const char*>(buf.data()), static_cast<gssize>(got));
        GtkTextBuffer* tb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(preview_text_view_));
        gtk_text_buffer_set_text(tb, safe_utf8, -1);
        g_free(safe_utf8);
        std::string hdr = f.name + "  — Text preview (" + format_bytes(got);
        if (f.size_bytes > got) hdr += " of " + format_bytes(f.size_bytes);
        hdr += ")";
        gtk_label_set_text(GTK_LABEL(preview_info_label_), hdr.c_str());
        gtk_stack_set_visible_child_name(GTK_STACK(preview_stack_), "text");
        return;
    }

    // 3. Structured Metadata Card for binary/video/archive/encrypted containers
    gtk_label_set_text(GTK_LABEL(preview_info_label_), (f.name + "  — Binary / Container Summary").c_str());
    char off_buf[48];
    std::snprintf(off_buf, sizeof(off_buf), "0x%llX", static_cast<unsigned long long>(f.primary_offset));
    std::string meta = "Full Path: " + f.full_path +
                       "\nDetected Type: " + f.detected_type +
                       "\nSize: " + format_bytes(f.size_bytes) + " (" + std::to_string(f.size_bytes) + " bytes)" +
                       "\nMapped Data: " + format_bytes(f.mapped_bytes) +
                       "\nRecovery Source: " + recovery_source_name(f.source) +
                       "\nStatus: " + status_for_file(f) +
                       "\nPrimary Disk Offset: " + off_buf +
                       "   |   Extents/Runs: " + std::to_string(f.runs.size()) +
                       "\n\nSwitch to the 'Hex View' tab to inspect raw bytes at any offset (including the file tail).";
    gtk_label_set_text(GTK_LABEL(preview_meta_label_), meta.c_str());
    gtk_stack_set_visible_child_name(GTK_STACK(preview_stack_), "meta");
}

void AppWindow::on_hex_jump(uint64_t new_offset) {
    if (!active_file_) return;
    if (new_offset >= active_file_->size_bytes && active_file_->size_bytes > 0) {
        new_offset = (active_file_->size_bytes > 4096)
                     ? ((active_file_->size_bytes - 4096) & ~15ULL)
                     : 0;
    }
    hex_offset_ = new_offset & ~15ULL;
    update_hex_view();
}

void AppWindow::on_hex_goto_entered() {
    const char* txt = gtk_editable_get_text(GTK_EDITABLE(hex_goto_entry_));
    if (!txt || !*txt) return;
    try {
        uint64_t off = std::stoull(txt, nullptr, 0);
        on_hex_jump(off);
    } catch (...) {
    }
}

void AppWindow::update_hex_view() {
    GtkTextBuffer* tb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(hex_text_view_));
    if (!active_file_) {
        gtk_label_set_text(GTK_LABEL(hex_info_label_), "Select a file in the tree to view raw hex.");
        gtk_text_buffer_set_text(tb, "", 0);
        return;
    }

    const auto& f = *active_file_;
    if (!f.has_data) {
        gtk_label_set_text(GTK_LABEL(hex_info_label_), (f.name + " — Metadata only").c_str());
        gtk_text_buffer_set_text(tb, "(No data blocks available for this entry.)", -1);
        return;
    }
    if (!scan_result_ || !scan_result_->source_device || !scan_result_->source_device->is_open()) {
        gtk_label_set_text(GTK_LABEL(hex_info_label_), (f.name + " — Source device not open").c_str());
        gtk_text_buffer_set_text(tb, "(Wait for scan to finish or re-open the drive/image to inspect bytes.)", -1);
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
    gtk_label_set_text(GTK_LABEL(hex_info_label_), hdr);

    if (got == 0) {
        gtk_text_buffer_set_text(tb, "(0 bytes at this offset)", -1);
        return;
    }

    std::string dump;
    dump.reserve((got / 16 + 2) * 82);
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
                line[pos++] = ' '; line[pos++] = ' '; line[pos++] = ' ';
            }
        }
        line[pos++] = ' ';
        line[pos++] = '|';
        for (size_t c = 0; c < n; ++c) {
            uint8_t b = buf[row + c];
            line[pos++] = (b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.';
        }
        line[pos++] = '|';
        line[pos++] = '\n';
        dump.append(line, static_cast<size_t>(pos));
    }

    gtk_text_buffer_set_text(tb, dump.c_str(), static_cast<gint>(dump.size()));
}

void AppWindow::update_controls_state() {
    bool is_busy = busy_.load();
    bool has_results = (scan_result_ != nullptr && !scan_result_->files.empty());
    gtk_widget_set_sensitive(device_dropdown_, !is_busy);
    gtk_widget_set_sensitive(refresh_btn_, !is_busy);
    gtk_widget_set_sensitive(menu_open_img_btn_, !is_busy);
    gtk_widget_set_sensitive(menu_load_scan_btn_, !is_busy);
    gtk_widget_set_sensitive(menu_save_scan_btn_, !is_busy && has_results);
    gtk_widget_set_sensitive(menu_export_csv_btn_, !is_busy && has_results);
    gtk_widget_set_sensitive(menu_clone_btn_, !is_busy);
    gtk_widget_set_visible(scan_btn_, !is_busy);
    gtk_widget_set_visible(stop_btn_, is_busy);
    gtk_widget_set_sensitive(select_all_btn_, !is_busy);
    gtk_widget_set_sensitive(clear_sel_btn_, !is_busy);
    if (opt_live_files_) gtk_widget_set_sensitive(opt_live_files_, !is_busy);
    update_selection_summary();
}

void AppWindow::on_about_clicked() {
    const char* authors[] = {"David Dahl (DahlTools)", nullptr};
    gtk_show_about_dialog(
        GTK_WINDOW(window_),
        "program-name", "Last Writes",
        "version", "1.4.0",
        "logo-icon-name", "org.lastwrites.app",
        "website", "https://github.com/DahlTools",
        "website-label", "GitHub — DahlTools",
        "copyright", "Copyright © 2026 David Dahl (DahlTools)",
        "comments", "Cross-platform low-level ext4, NTFS, exFAT, FAT32 & arbitrary-size raw data recovery tool.\n"
                    "Features bad-sector error tolerance with configurable skip-size slider, failing-drive "
                    "disk cloner, live image/text preview, 64-bit Hex Inspector, save/load scan sessions, "
                    "and streaming gigabyte-to-terabyte recovery.",
        "license-type", GTK_LICENSE_GPL_3_0,
        "authors", authors,
        nullptr);
}

void AppWindow::show_message_dialog(const std::string& title, const std::string& detail) {
    GtkAlertDialog* dlg = gtk_alert_dialog_new("%s", title.c_str());
    gtk_alert_dialog_set_detail(dlg, detail.c_str());
    const char* buttons[] = {"OK", nullptr};
    gtk_alert_dialog_set_buttons(dlg, buttons);
    gtk_alert_dialog_show(dlg, GTK_WINDOW(window_));
    g_object_unref(dlg);
}

} // namespace oer
