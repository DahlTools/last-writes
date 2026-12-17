// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "gui/app_window.hpp"

#include <memory>

static std::unique_ptr<oer::AppWindow> g_main_window;

static void on_activate(GtkApplication* app, gpointer /*user_data*/) {
    if (!g_main_window) {
        g_main_window = std::make_unique<oer::AppWindow>(app);
    }
    g_main_window->present();
}

static void on_shutdown(GApplication* /*app*/, gpointer /*user_data*/) {
    g_main_window.reset();
}

int main(int argc, char** argv) {
    GtkApplication* app = gtk_application_new("org.lastwrites.app", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), nullptr);
    g_signal_connect(app, "shutdown", G_CALLBACK(on_shutdown), nullptr);

    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
