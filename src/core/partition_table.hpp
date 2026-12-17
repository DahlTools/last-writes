// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace oer {

struct PartitionInfo {
    uint32_t index = 0;
    uint64_t offset_bytes = 0;
    uint64_t size_bytes = 0;
    std::string scheme;        // "Direct", "GPT", "MBR"
    std::string name;
    std::string volume_label;
    std::string fs_type;       // "ext4", "ntfs", "exfat", "fat32", or ""
    bool is_ext4 = false;
    bool is_supported_fs() const {
        return fs_type == "ext4" || fs_type == "ntfs" || fs_type == "exfat" || fs_type == "fat32";
    }
};

// Inspect a block device or disk image: checks for direct ext4 superblock first,
// then scans GPT and MBR partition tables to discover ext4 partitions.
std::vector<PartitionInfo> detect_partitions(const BlockDevice& dev);

} // namespace oer
