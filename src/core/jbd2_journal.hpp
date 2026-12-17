// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"
#include "core/ext4_structs.hpp"
#include "core/recovery_types.hpp"

#include <atomic>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace oer {

struct JournalBlockSnapshot {
    uint64_t fs_block_num = 0;
    uint32_t sequence = 0;
    std::vector<uint8_t> data;
};

struct JournalExtentSnapshot {
    uint16_t entries = 0;
    uint16_t depth = 0;
    uint32_t sequence = 0;
    std::vector<uint8_t> data;
};

struct JournalScanResult {
    // Best pre-deletion inode snapshots indexed by inode number
    std::unordered_map<uint32_t, Ext4Inode> recovered_inodes;
    // Distinct historical inode versions per inode (needed when an inode was recycled on a live FS!)
    std::unordered_map<uint32_t, std::vector<Ext4Inode>> historical_inodes;
    // Historical directory block payloads extracted from the journal
    std::vector<JournalBlockSnapshot> dir_blocks;
    // Best (most intact) historical extent tree blocks keyed by physical fs block number
    std::unordered_map<uint64_t, JournalExtentSnapshot> extent_blocks;
    uint32_t transactions_scanned = 0;
    uint32_t metadata_blocks_scanned = 0;
};

class Jbd2JournalScanner {
public:
    static JournalScanResult scan(const BlockDevice& dev,
                                  const Ext4Superblock& sb,
                                  const std::vector<Ext4GroupDesc>& groups,
                                  const std::vector<DataRun>& journal_runs,
                                  const ProgressCallback& progress_cb,
                                  const std::atomic<bool>& cancel_flag);
};

} // namespace oer
