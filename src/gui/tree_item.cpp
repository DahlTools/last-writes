// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "gui/tree_item.hpp"

struct _OerTreeItem {
    GObject parent_instance;
    std::shared_ptr<oer::TreeNode>* node;
    GListStore* children; // GListStore of OerTreeItem (nullptr for leaf files)
    OerTreeItem* parent;  // Non-owning pointer to parent item
    gboolean checked;
};

enum {
    PROP_0,
    PROP_CHECKED,
    N_PROPERTIES
};

enum {
    SIGNAL_STATS_CHANGED,
    N_SIGNALS
};

static GParamSpec* obj_properties[N_PROPERTIES] = {nullptr};
static guint obj_signals[N_SIGNALS] = {0};

G_DEFINE_TYPE(OerTreeItem, oer_tree_item, G_TYPE_OBJECT)

static void oer_tree_item_get_property(GObject* object, guint prop_id, GValue* value, GParamSpec* pspec) {
    OerTreeItem* self = OER_TREE_ITEM(object);
    switch (prop_id) {
        case PROP_CHECKED:
            g_value_set_boolean(value, self->checked);
            break;
        default:
            G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
            break;
    }
}

static void oer_tree_item_set_property(GObject* object, guint prop_id, const GValue* value, GParamSpec* pspec) {
    OerTreeItem* self = OER_TREE_ITEM(object);
    switch (prop_id) {
        case PROP_CHECKED: {
            gboolean val = g_value_get_boolean(value);
            if (self->checked != val) {
                self->checked = val;
                g_object_notify_by_pspec(object, obj_properties[PROP_CHECKED]);
            }
            break;
        }
        default:
            G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
            break;
    }
}

static void oer_tree_item_finalize(GObject* object) {
    OerTreeItem* self = OER_TREE_ITEM(object);
    delete self->node;
    self->node = nullptr;
    g_clear_object(&self->children);
    G_OBJECT_CLASS(oer_tree_item_parent_class)->finalize(object);
}

static void oer_tree_item_class_init(OerTreeItemClass* klass) {
    GObjectClass* gobj_class = G_OBJECT_CLASS(klass);
    gobj_class->finalize = oer_tree_item_finalize;
    gobj_class->get_property = oer_tree_item_get_property;
    gobj_class->set_property = oer_tree_item_set_property;

    obj_properties[PROP_CHECKED] = g_param_spec_boolean(
        "checked", "Checked", "Whether this item is selected for recovery",
        FALSE, static_cast<GParamFlags>(G_PARAM_READWRITE | G_PARAM_EXPLICIT_NOTIFY));
    g_object_class_install_properties(gobj_class, N_PROPERTIES, obj_properties);

    obj_signals[SIGNAL_STATS_CHANGED] = g_signal_new(
        "stats-changed",
        G_TYPE_FROM_CLASS(klass),
        G_SIGNAL_RUN_LAST,
        0,
        nullptr,
        nullptr,
        nullptr,
        G_TYPE_NONE,
        0);
}

static void oer_tree_item_init(OerTreeItem* self) {
    self->node = nullptr;
    self->children = nullptr;
    self->parent = nullptr;
    self->checked = FALSE;
}

OerTreeItem* oer_tree_item_new(const std::shared_ptr<oer::TreeNode>& node, OerTreeItem* parent) {
    auto* item = static_cast<OerTreeItem*>(g_object_new(OER_TYPE_TREE_ITEM, nullptr));
    item->node = new std::shared_ptr<oer::TreeNode>(node);
    item->parent = parent;
    if (node && node->is_directory) {
        item->children = g_list_store_new(OER_TYPE_TREE_ITEM);
    }
    return item;
}

std::shared_ptr<oer::TreeNode> oer_tree_item_get_node(OerTreeItem* item) {
    if (!item || !item->node) return nullptr;
    return *item->node;
}

GListStore* oer_tree_item_get_children(OerTreeItem* item) {
    return item ? item->children : nullptr;
}

OerTreeItem* oer_tree_item_get_parent(OerTreeItem* item) {
    return item ? item->parent : nullptr;
}

bool oer_tree_item_is_checked(OerTreeItem* item) {
    return item && item->checked != FALSE;
}

void oer_tree_item_set_checked(OerTreeItem* item, bool checked) {
    if (!item) return;
    gboolean v = checked ? TRUE : FALSE;
    if (item->checked != v) {
        item->checked = v;
        g_object_notify_by_pspec(G_OBJECT(item), obj_properties[PROP_CHECKED]);
    }
}

void oer_tree_item_set_checked_recursive(OerTreeItem* item, bool checked) {
    if (!item) return;
    oer_tree_item_set_checked(item, checked);
    if (item->children) {
        guint n = g_list_model_get_n_items(G_LIST_MODEL(item->children));
        for (guint i = 0; i < n; ++i) {
            auto* child = static_cast<OerTreeItem*>(g_list_model_get_item(G_LIST_MODEL(item->children), i));
            oer_tree_item_set_checked_recursive(child, checked);
            g_object_unref(child);
        }
    }
}

void oer_tree_item_sync_ancestors(OerTreeItem* item) {
    OerTreeItem* p = oer_tree_item_get_parent(item);
    while (p) {
        bool all_checked = true;
        bool any_child = false;
        if (p->children) {
            guint n = g_list_model_get_n_items(G_LIST_MODEL(p->children));
            for (guint i = 0; i < n; ++i) {
                any_child = true;
                auto* ch = static_cast<OerTreeItem*>(g_list_model_get_item(G_LIST_MODEL(p->children), i));
                if (!oer_tree_item_is_checked(ch)) {
                    all_checked = false;
                }
                g_object_unref(ch);
                if (!all_checked) break;
            }
        }
        oer_tree_item_set_checked(p, any_child && all_checked);
        p = oer_tree_item_get_parent(p);
    }
}

void oer_tree_item_notify_stats_changed(OerTreeItem* item) {
    if (!item) return;
    g_signal_emit(item, obj_signals[SIGNAL_STATS_CHANGED], 0);
}
