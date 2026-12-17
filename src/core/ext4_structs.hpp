// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/endian_utils.hpp"
#include "core/recovery_types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace oer {

// Ext4 feature flags
constexpr uint32_t EXT4_FEATURE_COMPAT_HAS_JOURNAL     = 0x0004;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_FILETYPE      = 0x0002;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_META_BG       = 0x0010;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_EXTENTS       = 0x0040;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_64BIT         = 0x0080;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_FLEX_BG       = 0x0200;
constexpr uint32_t EXT4_FEATURE_INCOMPAT_INLINE_DATA   = 0x8000;

// Inode mode & flags
constexpr uint16_t EXT4_S_IFMT  = 0xF000;
constexpr uint16_t EXT4_S_IFREG = 0x8000;
constexpr uint16_t EXT4_S_IFDIR = 0x4000;
constexpr uint16_t EXT4_S_IFLNK = 0xA000;

constexpr uint32_t EXT4_EXTENTS_FL     = 0x00080000;
constexpr uint32_t EXT4_INLINE_DATA_FL = 0x10000000;

constexpr uint16_t EXT4_EXTENT_MAGIC = 0xF30A;
constexpr uint16_t EXT4_SUPER_MAGIC  = 0xEF53;

// Directory entry file types
constexpr uint8_t EXT4_FT_UNKNOWN  = 0;
constexpr uint8_t EXT4_FT_REG_FILE = 1;
constexpr uint8_t EXT4_FT_DIR      = 2;
constexpr uint8_t EXT4_FT_SYMLINK  = 7;

struct Ext4Superblock {
    uint32_t inodes_count = 0;
    uint64_t blocks_count = 0;
    uint32_t first_data_block = 0;
    uint32_t block_size = 4096;
    uint32_t blocks_per_group = 0;
    uint32_t inodes_per_group = 0;
    uint32_t rev_level = 0;
    uint32_t first_ino = 11;
    uint16_t inode_size = 128;
    uint16_t desc_size = 32;
    uint32_t feature_compat = 0;
    uint32_t feature_incompat = 0;
    uint32_t feature_ro_compat = 0;
    uint32_t first_meta_bg = 0;
    uint32_t journal_inum = 8;
    uint32_t group_count = 0;
    std::string volume_name;
    bool is_64bit = false;
    bool has_meta_bg = false;
    bool valid = false;
};

struct Ext4GroupDesc {
    uint64_t block_bitmap = 0;
    uint64_t inode_bitmap = 0;
    uint64_t inode_table = 0;
    uint32_t free_blocks_count = 0;
    uint32_t free_inodes_count = 0;
};

struct Ext4Inode {
    uint32_t inode_num = 0;
    uint16_t mode = 0;
    uint16_t uid = 0;
    uint16_t gid = 0;
    uint64_t size = 0;
    uint32_t atime = 0;
    uint32_t ctime = 0;
    uint32_t mtime = 0;
    uint32_t dtime = 0;
    uint16_t links_count = 0;
    uint64_t blocks_512 = 0;
    uint32_t flags = 0;
    uint8_t raw_iblock[60]{};
    bool has_extents = false;
    bool has_inline_data = false;
    bool from_journal = false;

    bool is_regular() const { return (mode & EXT4_S_IFMT) == EXT4_S_IFREG; }
    bool is_directory() const { return (mode & EXT4_S_IFMT) == EXT4_S_IFDIR; }
    bool is_symlink() const { return (mode & EXT4_S_IFMT) == EXT4_S_IFLNK; }

    // Number of active extent entries in inline i_block header (0 if not extent or wiped)
    uint16_t extent_entries_count() const {
        if (read_le16(raw_iblock) != EXT4_EXTENT_MAGIC) return 0;
        uint16_t entries = read_le16(raw_iblock + 2);
        uint16_t max_entries = read_le16(raw_iblock + 4);
        if (max_entries == 0 || max_entries > 4 || entries > max_entries) return 0;
        return entries;
    }

    uint16_t extent_depth() const {
        if (read_le16(raw_iblock) != EXT4_EXTENT_MAGIC) return 0;
        return read_le16(raw_iblock + 6);
    }

    // True iff the inode actually references data blocks (handles ext4 leaving 0xF30A header
    // with eh_entries == 0 after deletion!).
    bool has_valid_block_map() const {
        if (has_inline_data) {
            return size > 0 && size <= 60;
        }
        if (has_extents || read_le16(raw_iblock) == EXT4_EXTENT_MAGIC) {
            return extent_entries_count() > 0;
        }
        for (int i = 0; i < 15; ++i) {
            if (read_le32(raw_iblock + i * 4) != 0) return true;
        }
        return false;
    }

    bool is_zeroed_blocks() const {
        return !has_valid_block_map();
    }
};

struct Ext4DirEntry {
    uint32_t parent_inode = 0;
    uint32_t child_inode = 0;
    uint8_t file_type = 0;
    std::string name;
    bool is_deleted = false;
    bool from_journal = false;
};

// Parse raw inode bytes into Ext4Inode struct
Ext4Inode parse_ext4_inode(const uint8_t* raw, size_t inode_size, uint32_t inode_num);

} // namespace oer
