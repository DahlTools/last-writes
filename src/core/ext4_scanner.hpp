// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"
#include "core/ext4_structs.hpp"
#include "core/recovery_types.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace oer {

// An unreferenced ext4 extent leaf block (0xF30A, depth 0) found in unallocated disk space
struct OrphanExtentBlock {
    uint64_t fs_block = 0;
    uint32_t first_logical = 0;
    uint16_t active_entries = 0;
    std::vector<uint8_t> data;
};

struct Ext4ScanResult {
    bool is_valid_ext4 = false;
    Ext4Superblock superblock;
    std::vector<RecoveredFile> files;
    // Block bitmap (1 bit per filesystem block) for skipping live blocks during raw carving
    // Empty if filesystem is huge (>16 TB at 4K blocks) to keep RAM bounded
    std::vector<uint8_t> allocated_block_bitmap;
    uint32_t block_size = 4096;
    uint32_t journal_transactions = 0;
};

class Ext4Scanner {
public:
    static bool parse_superblock(const BlockDevice& dev, Ext4Superblock& sb_out);

    static Ext4ScanResult scan(const BlockDevice& dev,
                               const ScanOptions& options,
                               const ProgressCallback& progress_cb,
                               const FileDiscoveredCallback& file_cb,
                               const std::atomic<bool>& cancel_flag);

    // Attempt to stitch unallocated on-disk 0xF30A orphan extent leaf blocks onto
    // any incomplete deleted ext4 files (returns number of files improved/completed).
    static size_t stitch_orphan_extent_blocks(const BlockDevice& dev,
                                              const Ext4Superblock& sb,
                                              const std::vector<uint8_t>& alloc_bitmap,
                                              const std::vector<OrphanExtentBlock>& orphan_blocks,
                                              std::vector<RecoveredFile>& files);

    // Read-only forensic diagnostic dump for a specific ext4 inode (live table, JBD2 journal
    // snapshots, inline/external extent tree, and ghost slack slots).
    static std::string inspect_inode_diagnostics(const BlockDevice& dev, uint32_t inode_num);
};

} // namespace oer
