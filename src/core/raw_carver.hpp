// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"
#include "core/ext4_scanner.hpp"
#include "core/recovery_types.hpp"

#include <atomic>
#include <cstdint>
#include <unordered_set>
#include <vector>

namespace oer {

class RawCarver {
public:
    // Stream-scan `dev` on `step_size` (typically ext4 block_size, e.g., 4096) boundaries,
    // recognizing raw files of ANY size (bytes up to multi-terabyte containers).
    // - `allocated_bitmap`: if non-empty and !options.raw_carve_allocated_blocks, skips allocated live blocks.
    // - `known_offsets`: physical byte offsets already recovered via ext4 metadata (avoid duplicates).
    static std::vector<RecoveredFile> scan(const BlockDevice& dev,
                                           uint32_t step_size,
                                           const std::vector<uint8_t>& allocated_bitmap,
                                           const std::unordered_set<uint64_t>& known_offsets,
                                           const ScanOptions& options,
                                           uint64_t start_file_id,
                                           const ProgressCallback& progress_cb,
                                           const FileDiscoveredCallback& file_cb,
                                           const std::atomic<bool>& cancel_flag,
                                           std::vector<OrphanExtentBlock>* orphan_extents_out = nullptr);

    // Public helper for testing container size calculation directly on any offset
    static uint64_t calculate_exact_size(const BlockDevice& dev,
                                         uint64_t start_offset,
                                         uint64_t max_available,
                                         const uint8_t* head,
                                         size_t head_len,
                                         bool& exact_out);
};

} // namespace oer
