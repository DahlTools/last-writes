// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/recovery_model.hpp"

#include <gio/gio.h>
#include <glib-object.h>
#include <memory>

G_BEGIN_DECLS

#define OER_TYPE_TREE_ITEM (oer_tree_item_get_type())
G_DECLARE_FINAL_TYPE(OerTreeItem, oer_tree_item, OER, TREE_ITEM, GObject)

G_END_DECLS

// C++ helpers for creating and manipulating OerTreeItem instances
OerTreeItem* oer_tree_item_new(const std::shared_ptr<oer::TreeNode>& node, OerTreeItem* parent);

std::shared_ptr<oer::TreeNode> oer_tree_item_get_node(OerTreeItem* item);
GListStore* oer_tree_item_get_children(OerTreeItem* item);
OerTreeItem* oer_tree_item_get_parent(OerTreeItem* item);

bool oer_tree_item_is_checked(OerTreeItem* item);
void oer_tree_item_set_checked(OerTreeItem* item, bool checked);
void oer_tree_item_set_checked_recursive(OerTreeItem* item, bool checked);
void oer_tree_item_sync_ancestors(OerTreeItem* item);

// Emit the "stats-changed" signal when a directory's live total_size / file_count updates during scanning
void oer_tree_item_notify_stats_changed(OerTreeItem* item);
