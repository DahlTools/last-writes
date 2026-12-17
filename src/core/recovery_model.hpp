// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/recovery_types.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace oer {

struct TreeNode {
    std::string name;
    std::string full_path;
    bool is_directory = false;
    uint64_t total_size = 0;
    uint64_t file_count = 0;
    std::shared_ptr<RecoveredFile> file; // non-null if !is_directory
    std::vector<std::shared_ptr<TreeNode>> children;
};

// Build a sorted hierarchical directory tree from a flat list of RecoveredFile records.
std::shared_ptr<TreeNode> build_recovery_tree(const std::vector<RecoveredFile>& files);

// Sanitize a relative recovery path so it cannot escape the destination directory
// and works cleanly on both Linux and Windows filesystems.
std::string sanitize_relative_path(const std::string& full_path);

} // namespace oer
