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

struct ExFatBootInfo {
    uint32_t bytes_per_sector = 512;
    uint32_t sectors_per_cluster = 64;
    uint32_t cluster_size = 32768;
    uint64_t fat_offset_bytes = 0;
    uint64_t fat_length_bytes = 0;
    uint64_t cluster_heap_offset_bytes = 0;
    uint32_t cluster_count = 0;
    uint32_t root_dir_cluster = 2;
    std::string volume_label;
    bool used_backup_vbr = false;
    bool valid = false;
};

struct ExFatScanResult {
    bool is_valid_exfat = false;
    ExFatBootInfo boot;
    std::vector<RecoveredFile> files;
    // Allocation bitmap (bit i corresponds to cluster i + 2)
    std::vector<uint8_t> allocated_cluster_bitmap;
    uint32_t cluster_size = 32768;
    uint64_t directories_scanned = 0;
};

class ExFatScanner {
public:
    static bool parse_boot_sector(const BlockDevice& dev, ExFatBootInfo& info_out);

    static ExFatScanResult scan(const BlockDevice& dev,
                                const ScanOptions& options,
                                const ProgressCallback& progress_cb,
                                const FileDiscoveredCallback& file_cb,
                                const std::atomic<bool>& cancel_flag);
};

} // namespace oer
