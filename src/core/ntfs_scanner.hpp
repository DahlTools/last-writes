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

struct NtfsBootInfo {
    uint32_t bytes_per_sector = 512;
    uint32_t sectors_per_cluster = 8;
    uint32_t cluster_size = 4096;
    uint32_t mft_record_size = 1024;
    uint64_t total_sectors = 0;
    uint64_t total_clusters = 0;
    uint64_t mft_lcn = 0;
    uint64_t mftmirr_lcn = 0;
    std::string volume_label;
    bool used_backup_vbr = false;
    bool valid = false;
};

struct NtfsScanResult {
    bool is_valid_ntfs = false;
    NtfsBootInfo boot;
    std::vector<RecoveredFile> files;
    // Cluster allocation bitmap from $Bitmap (MFT record 6)
    std::vector<uint8_t> allocated_cluster_bitmap;
    uint32_t cluster_size = 4096;
    uint64_t mft_records_scanned = 0;
};

class NtfsScanner {
public:
    static bool parse_boot_sector(const BlockDevice& dev, NtfsBootInfo& info_out);

    static NtfsScanResult scan(const BlockDevice& dev,
                               const ScanOptions& options,
                               const ProgressCallback& progress_cb,
                               const FileDiscoveredCallback& file_cb,
                               const std::atomic<bool>& cancel_flag);
};

} // namespace oer
