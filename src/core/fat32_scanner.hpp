// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"
#include "core/recovery_types.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace oer {

struct Fat32BootInfo {
    uint32_t bytes_per_sector = 512;
    uint32_t sectors_per_cluster = 8;
    uint32_t cluster_size = 4096;
    uint64_t fat_offset_bytes = 0;
    uint64_t fat_size_bytes = 0;
    uint64_t data_offset_bytes = 0;
    uint32_t total_clusters = 0;
    uint32_t root_cluster = 2;
    std::string volume_label;
    bool used_backup_vbr = false;
    bool valid = false;
};

struct Fat32ScanResult {
    bool is_valid_fat32 = false;
    Fat32BootInfo boot;
    std::vector<RecoveredFile> files;
    uint32_t cluster_size = 4096;
    uint64_t directories_scanned = 0;
};

class Fat32Scanner {
public:
    static bool parse_boot_sector(const BlockDevice& dev, Fat32BootInfo& info_out);

    static Fat32ScanResult scan(const BlockDevice& dev,
                                const ScanOptions& options,
                                const ProgressCallback& progress_cb,
                                const FileDiscoveredCallback& file_cb,
                                const std::atomic<bool>& cancel_flag);
};

} // namespace oer
