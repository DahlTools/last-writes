// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"
#include "core/ext4_structs.hpp"
#include "core/partition_table.hpp"
#include "core/recovery_model.hpp"
#include "core/recovery_types.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace oer {

struct PartitionSliceDesc {
    uint64_t offset_bytes = 0;
    uint64_t size_bytes = 0;
    std::string label;
};

struct ScanResult {
    std::string source_path;
    uint64_t source_size_bytes = 0;
    std::shared_ptr<BlockDevice> source_device;
    std::vector<std::shared_ptr<BlockDevice>> partition_devices;
    std::vector<PartitionSliceDesc> partition_slices;
    std::vector<PartitionInfo> partitions;

    bool ext4_detected = false;
    std::string detected_fs_type;   // "ext4", "ntfs", "exfat", or ""
    uint32_t detected_block_size = 4096;
    Ext4Superblock primary_superblock;
    uint32_t journal_transactions = 0;

    std::vector<RecoveredFile> files;
    // Maps file index -> index into partition_devices
    std::vector<size_t> file_device_index;
    std::shared_ptr<TreeNode> root;
    bool live_files_loaded = false;
    bool cancelled = false;
};

struct RecoveryProgress {
    std::string current_file;
    uint64_t files_done = 0;
    uint64_t files_total = 0;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    uint64_t bad_regions_skipped = 0;
    uint64_t unreadable_bytes = 0;
    double fraction = 0.0;
};

struct RecoverySummary {
    uint64_t recovered_files = 0;
    uint64_t partial_damaged_files = 0;
    uint64_t skipped_no_data = 0;
    uint64_t failed_files = 0;
    uint64_t total_bytes_written = 0;
    uint64_t total_bad_regions = 0;
    uint64_t total_unreadable_bytes = 0;
    bool cancelled = false;
    std::vector<std::string> errors;
};

struct CloneProgress {
    uint64_t bytes_cloned = 0;
    uint64_t total_bytes = 0;
    uint64_t bad_regions_skipped = 0;
    uint64_t unreadable_bytes = 0;
    double speed_mb_s = 0.0;
    double fraction = 0.0;
};

struct CloneSummary {
    bool success = false;
    bool cancelled = false;
    uint64_t bytes_written = 0;
    uint64_t bad_regions_skipped = 0;
    uint64_t unreadable_bytes = 0;
    std::string error_message;
};

using RecoveryProgressCallback = std::function<void(const RecoveryProgress&)>;
using CloneProgressCallback = std::function<void(const CloneProgress&)>;

class RecoveryEngine {
public:
    static ScanResult scan(const std::shared_ptr<BlockDevice>& dev,
                           const ScanOptions& options,
                           const ProgressCallback& progress_cb,
                           const std::atomic<bool>& cancel_flag,
                           const FileDiscoveredCallback& file_cb = nullptr);

    // Fast on-demand metadata-only pass: enumerates existing (non-deleted) files from
    // the already-open source device/partitions and merges them into `scan_result`
    // WITHOUT re-running raw carving or disturbing existing deleted/carved items.
    static size_t load_existing_files(ScanResult& scan_result,
                                      const ReadToleranceOptions& tolerance,
                                      const ProgressCallback& progress_cb,
                                      const std::atomic<bool>& cancel_flag,
                                      const FileDiscoveredCallback& file_cb = nullptr);

    static RecoverySummary recover_files(const ScanResult& scan_result,
                                         const std::vector<const RecoveredFile*>& selected_files,
                                         const std::string& dest_directory,
                                         const RecoveryProgressCallback& progress_cb,
                                         const std::atomic<bool>& cancel_flag,
                                         const ReadToleranceOptions& tolerance = ReadToleranceOptions{});

    // Clone an entire drive or partition to a raw .img file with bad-sector tolerance.
    static CloneSummary clone_device_to_image(const std::shared_ptr<BlockDevice>& dev,
                                              const std::string& dest_img_path,
                                              const ReadToleranceOptions& tolerance,
                                              const CloneProgressCallback& progress_cb,
                                              const std::atomic<bool>& cancel_flag);

    // Export a CSV report of all discovered files (path, size, inode, type, source, status, offset).
    static bool export_scan_report_csv(const ScanResult& scan_result,
                                       const std::string& csv_path,
                                       std::string& error_out);

    // Read an arbitrary byte slice from any RecoveredFile (for Preview & Hex Inspector).
    static size_t read_file_slice(const ScanResult& scan_result,
                                  const RecoveredFile& file,
                                  uint64_t file_offset,
                                  void* buffer,
                                  size_t length);
};

} // namespace oer
