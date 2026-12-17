// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/ext4_scanner.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"
#include "core/jbd2_journal.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace oer {

Ext4Inode parse_ext4_inode(const uint8_t* raw, size_t inode_size, uint32_t inode_num) {
    Ext4Inode ino;
    ino.inode_num = inode_num;
    if (inode_size < 128) return ino;

    ino.mode = read_le16(raw + 0x00);
    ino.uid = read_le16(raw + 0x02);
    uint32_t size_lo = read_le32(raw + 0x04);
    ino.atime = read_le32(raw + 0x08);
    ino.ctime = read_le32(raw + 0x0C);
    ino.mtime = read_le32(raw + 0x10);
    ino.dtime = read_le32(raw + 0x14);
    ino.gid = read_le16(raw + 0x18);
    ino.links_count = read_le16(raw + 0x1A);
    uint32_t blocks_lo = read_le32(raw + 0x1C);
    ino.flags = read_le32(raw + 0x20);
    std::memcpy(ino.raw_iblock, raw + 0x28, 60);

    uint32_t size_hi = read_le32(raw + 0x6C);
    if (ino.is_regular()) {
        ino.size = static_cast<uint64_t>(size_lo) | (static_cast<uint64_t>(size_hi) << 32);
    } else {
        ino.size = size_lo;
    }

    uint16_t blocks_hi = read_le16(raw + 0x74);
    ino.blocks_512 = static_cast<uint64_t>(blocks_lo) | (static_cast<uint64_t>(blocks_hi) << 32);

    ino.has_extents = (ino.flags & EXT4_EXTENTS_FL) != 0;
    ino.has_inline_data = (ino.flags & EXT4_INLINE_DATA_FL) != 0;
    return ino;
}

bool Ext4Scanner::parse_superblock(const BlockDevice& dev, Ext4Superblock& sb) {
    sb = Ext4Superblock{};
    uint8_t raw[1024];
    if (!dev.read_exact(1024, raw, sizeof(raw))) return false;

    uint16_t magic = read_le16(raw + 0x38);
    if (magic != EXT4_SUPER_MAGIC) return false;

    uint32_t log_bs = read_le32(raw + 0x18);
    if (log_bs > 6) return false;

    sb.inodes_count = read_le32(raw + 0x00);
    uint32_t blocks_lo = read_le32(raw + 0x04);
    sb.first_data_block = read_le32(raw + 0x14);
    sb.block_size = 1024U << log_bs;
    sb.blocks_per_group = read_le32(raw + 0x20);
    sb.inodes_per_group = read_le32(raw + 0x28);
    sb.rev_level = read_le32(raw + 0x4C);
    sb.first_ino = (sb.rev_level >= 1) ? read_le32(raw + 0x54) : 11;
    sb.inode_size = (sb.rev_level >= 1) ? read_le16(raw + 0x58) : 128;
    if (sb.inode_size < 128 || sb.inode_size > sb.block_size) sb.inode_size = 128;

    sb.feature_compat = read_le32(raw + 0x5C);
    sb.feature_incompat = read_le32(raw + 0x60);
    sb.feature_ro_compat = read_le32(raw + 0x64);
    sb.is_64bit = (sb.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
    sb.has_meta_bg = (sb.feature_incompat & EXT4_FEATURE_INCOMPAT_META_BG) != 0;
    sb.first_meta_bg = read_le32(raw + 0x104);

    if (sb.is_64bit) {
        uint32_t blocks_hi = read_le32(raw + 0x150);
        sb.blocks_count = static_cast<uint64_t>(blocks_lo) | (static_cast<uint64_t>(blocks_hi) << 32);
        sb.desc_size = read_le16(raw + 0xFE);
        if (sb.desc_size < 64) sb.desc_size = 64;
    } else {
        sb.blocks_count = blocks_lo;
        sb.desc_size = 32;
    }

    sb.journal_inum = read_le32(raw + 0xE0);
    if (sb.journal_inum == 0) sb.journal_inum = 8;

    char vol[17];
    std::memcpy(vol, raw + 0x78, 16);
    vol[16] = '\0';
    sb.volume_name = vol;
    while (!sb.volume_name.empty() && sb.volume_name.back() == ' ') sb.volume_name.pop_back();

    if (sb.blocks_per_group == 0 || sb.inodes_per_group == 0 || sb.blocks_count == 0) {
        return false;
    }

    uint64_t gcount = (sb.blocks_count - sb.first_data_block + sb.blocks_per_group - 1) / sb.blocks_per_group;
    if (gcount == 0 || gcount > 10000000ULL) return false;
    sb.group_count = static_cast<uint32_t>(gcount);
    sb.valid = true;
    return true;
}

namespace {

Ext4GroupDesc parse_one_group_desc(const uint8_t* p, const Ext4Superblock& sb) {
    Ext4GroupDesc gd;
    uint32_t bb_lo = read_le32(p + 0x00);
    uint32_t ib_lo = read_le32(p + 0x04);
    uint32_t it_lo = read_le32(p + 0x08);
    uint16_t fb_lo = read_le16(p + 0x0C);
    uint16_t fi_lo = read_le16(p + 0x0E);

    if (sb.is_64bit && sb.desc_size >= 64) {
        uint32_t bb_hi = read_le32(p + 0x20);
        uint32_t ib_hi = read_le32(p + 0x24);
        uint32_t it_hi = read_le32(p + 0x28);
        uint16_t fb_hi = read_le16(p + 0x2C);
        uint16_t fi_hi = read_le16(p + 0x2E);
        gd.block_bitmap = (static_cast<uint64_t>(bb_hi) << 32) | bb_lo;
        gd.inode_bitmap = (static_cast<uint64_t>(ib_hi) << 32) | ib_lo;
        gd.inode_table = (static_cast<uint64_t>(it_hi) << 32) | it_lo;
        gd.free_blocks_count = (static_cast<uint32_t>(fb_hi) << 16) | fb_lo;
        gd.free_inodes_count = (static_cast<uint32_t>(fi_hi) << 16) | fi_lo;
    } else {
        gd.block_bitmap = bb_lo;
        gd.inode_bitmap = ib_lo;
        gd.inode_table = it_lo;
        gd.free_blocks_count = fb_lo;
        gd.free_inodes_count = fi_lo;
    }
    return gd;
}

std::vector<Ext4GroupDesc> read_group_descriptors(const BlockDevice& dev, const Ext4Superblock& sb) {
    std::vector<Ext4GroupDesc> groups;
    groups.reserve(sb.group_count);

    uint64_t gdt_block = (sb.block_size == 1024) ? 2 : 1;
    uint32_t desc_per_block = sb.block_size / sb.desc_size;
    if (desc_per_block == 0) return groups;

    uint32_t regular_groups = sb.group_count;
    if (sb.has_meta_bg && sb.first_meta_bg > 0) {
        uint64_t limit = static_cast<uint64_t>(sb.first_meta_bg) * desc_per_block;
        if (limit < regular_groups) regular_groups = static_cast<uint32_t>(limit);
    }

    // Read contiguous GDT portion
    if (regular_groups > 0) {
        std::vector<uint8_t> raw(static_cast<size_t>(regular_groups) * sb.desc_size);
        if (!dev.read_exact(gdt_block * sb.block_size, raw.data(), raw.size())) {
            return groups;
        }
        for (uint32_t g = 0; g < regular_groups; ++g) {
            groups.push_back(parse_one_group_desc(raw.data() + static_cast<size_t>(g) * sb.desc_size, sb));
        }
    }

    // Handle META_BG groups (common on online-resized root partitions!)
    if (sb.has_meta_bg && regular_groups < sb.group_count) {
        std::vector<uint8_t> blk(sb.block_size);
        for (uint32_t g = regular_groups; g < sb.group_count; g += desc_per_block) {
            uint64_t meta_blk = static_cast<uint64_t>(g) * sb.blocks_per_group + sb.first_data_block;
            // In a meta block group, the descriptor block sits right after the backup superblock (or at start)
            // First group of a meta_bg has backup superblock if sparse_super applies; check magic
            if (!dev.read_exact(meta_blk * sb.block_size, blk.data(), sb.block_size)) break;
            if (sb.block_size >= 2048 && read_le16(blk.data() + 1024 + 0x38) == EXT4_SUPER_MAGIC) {
                ++meta_blk;
                if (!dev.read_exact(meta_blk * sb.block_size, blk.data(), sb.block_size)) break;
            }
            uint32_t batch = std::min<uint32_t>(desc_per_block, sb.group_count - g);
            for (uint32_t i = 0; i < batch; ++i) {
                groups.push_back(parse_one_group_desc(blk.data() + static_cast<size_t>(i) * sb.desc_size, sb));
            }
        }
    }

    return groups;
}

struct ExtentLeaf {
    uint32_t logical_block = 0;
    uint64_t physical_block = 0;
    uint32_t block_count = 0;
    bool unwritten = false;
};

struct ExtentTreeResult {
    std::vector<DataRun> runs;
    uint64_t mapped_bytes = 0;
    bool missing_subtree = false;
};

bool valid_extent_node(const uint8_t* buf, size_t size,
                       uint16_t& entries_out, uint16_t& max_entries_out, uint16_t& depth_out,
                       bool allow_zero_entries = false) {
    if (size < 12) return false;
    uint16_t magic = read_le16(buf);
    if (magic != EXT4_EXTENT_MAGIC) return false;
    uint16_t entries = read_le16(buf + 2);
    uint16_t max_entries = read_le16(buf + 4);
    uint16_t depth = read_le16(buf + 6);
    if (depth > 5 || max_entries == 0 || entries > max_entries) return false;
    if (!allow_zero_entries && entries == 0) return false;
    if (12ULL + static_cast<uint64_t>(max_entries) * 12ULL > size) return false;
    entries_out = entries;
    max_entries_out = max_entries;
    depth_out = depth;
    return true;
}

const uint8_t* select_best_child_extent_block(
    const BlockDevice& dev,
    const Ext4Superblock& sb,
    uint64_t child_blk,
    uint16_t expected_depth,
    bool allow_ghost,
    const std::unordered_map<uint64_t, JournalExtentSnapshot>* journal_extents,
    std::vector<uint8_t>& disk_buf_storage,
    uint16_t& out_entries) {
    const uint8_t* best_buf = nullptr;
    uint16_t best_entries = 0;
    bool found_any = false;

    if (journal_extents) {
        auto jit = journal_extents->find(child_blk);
        if (jit != journal_extents->end() && jit->second.data.size() == sb.block_size) {
            uint16_t je = 0, jmax = 0, jd = 0;
            if (valid_extent_node(jit->second.data.data(), sb.block_size, je, jmax, jd, allow_ghost) &&
                jd == expected_depth) {
                best_buf = jit->second.data.data();
                best_entries = je;
                found_any = true;
            }
        }
    }

    if (dev.read_exact(child_blk * sb.block_size, disk_buf_storage.data(), sb.block_size)) {
        uint16_t de = 0, dmax = 0, dd = 0;
        if (valid_extent_node(disk_buf_storage.data(), sb.block_size, de, dmax, dd, allow_ghost) &&
            dd == expected_depth && (!found_any || de > best_entries)) {
            best_buf = disk_buf_storage.data();
            best_entries = de;
            found_any = true;
        }
    }

    out_entries = best_entries;
    return found_any ? best_buf : nullptr;
}

void collect_extents_recursive(const BlockDevice& dev,
                               const Ext4Superblock& sb,
                               const uint8_t* node_buf,
                               size_t node_size,
                               int expected_depth,
                               int max_recursion,
                               bool allow_ghost,
                               uint64_t max_logical_blocks,
                               uint64_t leaf_logical_limit,
                               const std::unordered_map<uint64_t, JournalExtentSnapshot>* journal_extents,
                               std::unordered_set<uint64_t>& visited_blocks,
                               std::vector<ExtentLeaf>& leaves,
                               bool& missing_subtree) {
    if (max_recursion < 0 || node_size < 12) {
        missing_subtree = true;
        return;
    }
    uint16_t entries = 0, max_entries = 0, depth = 0;
    if (!valid_extent_node(node_buf, node_size, entries, max_entries, depth, allow_ghost)) {
        missing_subtree = true;
        return;
    }
    if (expected_depth >= 0 && depth != static_cast<uint16_t>(expected_depth)) {
        missing_subtree = true;
        return;
    }

    if (depth == 0) {
        uint64_t last_logical_end = 0;
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t* e = node_buf + 12 + i * 12;
            uint32_t ee_block = read_le32(e + 0);
            uint16_t ee_len = read_le16(e + 4);
            uint16_t ee_start_hi = read_le16(e + 6);
            uint32_t ee_start_lo = read_le32(e + 8);

            bool uninit = (ee_len > 32768);
            uint32_t len = uninit ? (ee_len - 32768) : ee_len;
            uint64_t phys = (static_cast<uint64_t>(ee_start_hi) << 32) | ee_start_lo;

            if (len == 0 || phys == 0 || phys + len > sb.blocks_count) {
                missing_subtree = true;
                continue;
            }
            leaves.push_back({ee_block, phys, len, uninit});
            last_logical_end = static_cast<uint64_t>(ee_block) + len;
        }

        // Ghost leaf extent recovery:
        // Linux ext4_ext_rm_leaf() decrements eh_entries and zeroes ONLY ex->ee_len (leaving
        // ee_block, ee_start_hi, ee_start_lo intact in bytes [12..block_size]!).
        // When ee_len == 0 on a deleted leaf slot, we reconstruct the exact extent length
        // from consecutive logical offsets: len[k] = L[k+1] - L[k] (bounded by 32768)!
        if (allow_ghost && entries < max_entries) {
            struct RawGhostSlot {
                uint32_t ee_block = 0;
                uint16_t ee_len = 0;
                uint64_t phys = 0;
            };
            std::vector<RawGhostSlot> ghosts;
            uint64_t prev_logical = last_logical_end;
            bool have_prev = (entries > 0);

            for (uint16_t i = entries; i < max_entries; ++i) {
                const uint8_t* e = node_buf + 12 + i * 12;
                uint32_t ee_block = read_le32(e + 0);
                uint16_t ee_len = read_le16(e + 4);
                uint16_t ee_start_hi = read_le16(e + 6);
                uint32_t ee_start_lo = read_le32(e + 8);
                uint64_t phys = (static_cast<uint64_t>(ee_start_hi) << 32) | ee_start_lo;

                if (phys == 0 || phys >= sb.blocks_count) break;
                if (have_prev && ee_block < prev_logical) break;
                if (!ghosts.empty() && ee_block <= ghosts.back().ee_block) break;
                if (max_logical_blocks > 0 && ee_block >= max_logical_blocks) break;

                ghosts.push_back({ee_block, ee_len, phys});
                if (ee_len > 0) {
                    uint32_t l = (ee_len > 32768) ? (ee_len - 32768) : ee_len;
                    prev_logical = static_cast<uint64_t>(ee_block) + l;
                } else {
                    prev_logical = static_cast<uint64_t>(ee_block) + 1;
                }
                have_prev = true;
            }

            uint64_t upper_bound = (leaf_logical_limit > 0) ? leaf_logical_limit : max_logical_blocks;
            for (size_t k = 0; k < ghosts.size(); ++k) {
                const auto& g = ghosts[k];
                bool uninit = false;
                uint32_t len = 0;

                if (g.ee_len > 0) {
                    uninit = (g.ee_len > 32768);
                    len = uninit ? (g.ee_len - 32768) : g.ee_len;
                } else if (k + 1 < ghosts.size()) {
                    uint64_t delta = static_cast<uint64_t>(ghosts[k + 1].ee_block) - g.ee_block;
                    if (delta >= 1 && delta <= 32768) {
                        len = static_cast<uint32_t>(delta);
                    }
                } else if (upper_bound > g.ee_block) {
                    uint64_t delta = std::min<uint64_t>(32768ULL, upper_bound - g.ee_block);
                    if (delta >= 1) {
                        len = static_cast<uint32_t>(delta);
                    }
                }

                if (len == 0 || g.phys + len > sb.blocks_count) continue;
                leaves.push_back({g.ee_block, g.phys, len, uninit});
            }
        }
    } else {
        std::vector<uint8_t> disk_buf(sb.block_size);

        // Gather both active index slots [0..entries-1] and candidate ghost slots [entries..max_entries-1]
        // upfront so we know each child's exact upper logical bound (next sibling's ei_block)!
        struct ChildRef {
            uint32_t ei_block = 0;
            uint64_t child_blk = 0;
            bool is_ghost = false;
        };
        std::vector<ChildRef> children;
        uint32_t last_ei_block = 0;
        bool have_last_ei = false;

        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t* idx = node_buf + 12 + i * 12;
            uint32_t ei_block = read_le32(idx + 0);
            uint32_t ei_leaf_lo = read_le32(idx + 4);
            uint16_t ei_leaf_hi = read_le16(idx + 8);
            uint64_t child_blk = (static_cast<uint64_t>(ei_leaf_hi) << 32) | ei_leaf_lo;
            last_ei_block = ei_block;
            have_last_ei = true;
            children.push_back({ei_block, child_blk, false});
        }

        if (allow_ghost && entries < max_entries) {
            for (uint16_t i = entries; i < max_entries; ++i) {
                const uint8_t* idx = node_buf + 12 + i * 12;
                uint32_t ei_block = read_le32(idx + 0);
                uint32_t ei_leaf_lo = read_le32(idx + 4);
                uint16_t ei_leaf_hi = read_le16(idx + 8);
                uint64_t child_blk = (static_cast<uint64_t>(ei_leaf_hi) << 32) | ei_leaf_lo;

                if (child_blk == 0 || child_blk >= sb.blocks_count) break;
                if (have_last_ei && ei_block <= last_ei_block) break;
                if (max_logical_blocks > 0 && ei_block >= max_logical_blocks) break;

                children.push_back({ei_block, child_blk, true});
                last_ei_block = ei_block;
                have_last_ei = true;
            }
        }

        for (size_t ci = 0; ci < children.size(); ++ci) {
            const auto& ch = children[ci];
            if (ch.child_blk == 0 || ch.child_blk >= sb.blocks_count) {
                if (!ch.is_ghost) missing_subtree = true;
                continue;
            }
            if (visited_blocks.count(ch.child_blk)) continue;

            uint16_t best_entries = 0;
            const uint8_t* best_buf = select_best_child_extent_block(
                dev, sb, ch.child_blk, depth - 1, allow_ghost || ch.is_ghost,
                journal_extents, disk_buf, best_entries);

            if (!best_buf) {
                if (!ch.is_ghost) missing_subtree = true;
                continue;
            }
            if (ch.is_ghost) {
                uint32_t child_first_logical = read_le32(best_buf + 12);
                if (child_first_logical != ch.ei_block) continue;
            }

            uint64_t child_limit = (ci + 1 < children.size())
                                   ? static_cast<uint64_t>(children[ci + 1].ei_block)
                                   : leaf_logical_limit;

            visited_blocks.insert(ch.child_blk);
            collect_extents_recursive(dev, sb, best_buf, sb.block_size,
                                      depth - 1, max_recursion - 1,
                                      allow_ghost || ch.is_ghost,
                                      max_logical_blocks, child_limit,
                                      journal_extents, visited_blocks, leaves, missing_subtree);
        }
    }
}

void collect_legacy_indirect(const BlockDevice& dev,
                             const Ext4Superblock& sb,
                             uint64_t blk_num,
                             int level,
                             uint64_t& remaining_blocks,
                             std::vector<uint64_t>& out_blocks) {
    if (remaining_blocks == 0 || blk_num == 0 || blk_num >= sb.blocks_count) return;
    if (level == 0) {
        out_blocks.push_back(blk_num);
        --remaining_blocks;
        return;
    }
    std::vector<uint8_t> buf(sb.block_size);
    if (!dev.read_exact(blk_num * sb.block_size, buf.data(), sb.block_size)) return;
    uint32_t ptrs = sb.block_size / 4;
    for (uint32_t i = 0; i < ptrs && remaining_blocks > 0; ++i) {
        uint32_t ptr = read_le32(buf.data() + i * 4);
        if (ptr == 0) {
            if (level == 1) {
                out_blocks.push_back(0);
                --remaining_blocks;
            }
            continue;
        }
        collect_legacy_indirect(dev, sb, ptr, level - 1, remaining_blocks, out_blocks);
    }
}

ExtentTreeResult extract_inode_runs(const BlockDevice& dev,
                                    const Ext4Superblock& sb,
                                    const Ext4Inode& ino,
                                    const std::unordered_map<uint64_t, JournalExtentSnapshot>* journal_extents,
                                    std::vector<uint8_t>* inline_data_out = nullptr,
                                    bool allow_ghost_recovery = false) {
    ExtentTreeResult out;

    if (ino.has_inline_data) {
        if (inline_data_out && ino.size > 0 && ino.size <= 60) {
            inline_data_out->assign(ino.raw_iblock, ino.raw_iblock + ino.size);
            out.mapped_bytes = ino.size;
        }
        return out;
    }

    if (!ino.has_valid_block_map() &&
        !(allow_ghost_recovery && ino.size > 0 && read_le16(ino.raw_iblock) == EXT4_EXTENT_MAGIC)) {
        return out;
    }

    if (ino.has_extents || read_le16(ino.raw_iblock) == EXT4_EXTENT_MAGIC) {
        uint64_t total_file_blocks = (ino.size + sb.block_size - 1) / sb.block_size;
        std::vector<ExtentLeaf> leaves;
        std::unordered_set<uint64_t> visited_blocks;
        collect_extents_recursive(dev, sb, ino.raw_iblock, 60, -1, 6,
                                  allow_ghost_recovery, total_file_blocks, total_file_blocks,
                                  journal_extents, visited_blocks, leaves, out.missing_subtree);

        // Journal leaf stitching for incomplete large deleted files (supports BOTH missing HEAD/MIDDLE gaps AND missing TAIL!):
        if (allow_ghost_recovery && journal_extents && !leaves.empty() && total_file_blocks > 0) {
            bool stitched_any = true;
            int stitch_guard = 0;
            while (stitched_any && stitch_guard++ < 64) {
                stitched_any = false;
                std::sort(leaves.begin(), leaves.end(),
                          [](const ExtentLeaf& a, const ExtentLeaf& b) {
                              return a.logical_block < b.logical_block;
                          });

                // Find first missing logical gap [gap_start .. gap_end)
                uint64_t gap_start = 0;
                uint64_t gap_end = 0;
                uint64_t cur = 0;
                for (const auto& lf : leaves) {
                    if (lf.logical_block > cur) {
                        gap_start = cur;
                        gap_end = lf.logical_block;
                        break;
                    }
                    uint64_t end = static_cast<uint64_t>(lf.logical_block) + lf.block_count;
                    if (end > cur) cur = end;
                }
                if (gap_end == 0 && cur < total_file_blocks) {
                    gap_start = cur;
                    gap_end = total_file_blocks;
                }
                if (gap_end <= gap_start) break;

                uint64_t best_blk = 0;
                const JournalExtentSnapshot* best_snap = nullptr;
                for (const auto& [fs_blk, snap] : *journal_extents) {
                    if (snap.depth != 0 || snap.data.size() != sb.block_size) continue;
                    if (visited_blocks.count(fs_blk)) continue;
                    uint32_t first_logical = read_le32(snap.data.data() + 12);
                    if (first_logical != gap_start) continue;

                    // When filling a head/middle gap starting at 0, require the leaf block's end
                    // logical block to match gap_end EXACTLY so we never stitch a different file's leaf!
                    if (gap_start == 0 && gap_end < total_file_blocks) {
                        if (snap.entries == 0) continue;
                        const uint8_t* le = snap.data.data() + 12 + (snap.entries - 1) * 12;
                        uint32_t lb = read_le32(le);
                        uint16_t ll = read_le16(le + 4);
                        uint32_t eff = (ll > 32768) ? (ll - 32768) : ll;
                        if (static_cast<uint64_t>(lb) + eff != gap_end) continue;
                    }

                    if (!best_snap || snap.entries > best_snap->entries) {
                        best_blk = fs_blk;
                        best_snap = &snap;
                    }
                }
                if (best_snap) {
                    visited_blocks.insert(best_blk);
                    bool sub_missing = false;
                    collect_extents_recursive(dev, sb, best_snap->data.data(), sb.block_size,
                                              0, 1, true, total_file_blocks, gap_end,
                                              journal_extents, visited_blocks, leaves, sub_missing);
                    stitched_any = true;
                }
            }
        }

        if (leaves.empty()) return out;

        std::sort(leaves.begin(), leaves.end(),
                  [](const ExtentLeaf& a, const ExtentLeaf& b) {
                      return a.logical_block < b.logical_block;
                  });

        uint64_t expected_logical = 0;
        uint64_t file_bytes_left = ino.size;
        bool use_size_cap = (ino.size > 0);

        for (const auto& leaf : leaves) {
            if (use_size_cap && file_bytes_left == 0) break;
            // Skip duplicate/overlapping extents if any
            if (leaf.logical_block < expected_logical) continue;

            if (leaf.logical_block > expected_logical) {
                uint64_t hole_bytes = (leaf.logical_block - expected_logical) * sb.block_size;
                if (use_size_cap && hole_bytes > file_bytes_left) hole_bytes = file_bytes_left;
                out.runs.push_back({0, hole_bytes, true});
                if (use_size_cap) file_bytes_left -= hole_bytes;
                // Note: if missing_subtree is true, this hole represents missing extent blocks!
                if (!out.missing_subtree) out.mapped_bytes += hole_bytes;
            }
            if (use_size_cap && file_bytes_left == 0) break;

            uint64_t run_bytes = static_cast<uint64_t>(leaf.block_count) * sb.block_size;
            if (use_size_cap && run_bytes > file_bytes_left) run_bytes = file_bytes_left;

            if (leaf.unwritten) {
                out.runs.push_back({0, run_bytes, true});
            } else {
                uint64_t phys_off = leaf.physical_block * sb.block_size;
                if (!out.runs.empty() && !out.runs.back().is_sparse &&
                    out.runs.back().disk_offset + out.runs.back().length == phys_off) {
                    out.runs.back().length += run_bytes;
                } else {
                    out.runs.push_back({phys_off, run_bytes, false});
                }
            }
            out.mapped_bytes += run_bytes;
            if (use_size_cap) file_bytes_left -= run_bytes;
            expected_logical = leaf.logical_block + leaf.block_count;
        }

        // If extent leaves stopped short of ino.size (e.g. missing tail extent block on a 45 GB file!),
        // flag missing_subtree so status accurately reports Incomplete instead of "Good"!
        if (use_size_cap && file_bytes_left > 0) {
            out.missing_subtree = true;
        } else if (use_size_cap && out.mapped_bytes >= ino.size) {
            out.missing_subtree = false;
        }
        return out;
    }

    // Legacy ext2/ext3 direct + indirect block pointers
    uint64_t total_blocks = (ino.size + sb.block_size - 1) / sb.block_size;
    if (total_blocks == 0 || total_blocks > sb.blocks_count) return out;

    std::vector<uint64_t> blks;
    uint64_t rem = total_blocks;

    for (int i = 0; i < 12 && rem > 0; ++i) {
        uint32_t ptr = read_le32(ino.raw_iblock + i * 4);
        if (ptr >= sb.blocks_count) return out;
        blks.push_back(ptr);
        --rem;
    }
    if (rem > 0) collect_legacy_indirect(dev, sb, read_le32(ino.raw_iblock + 12 * 4), 1, rem, blks);
    if (rem > 0) collect_legacy_indirect(dev, sb, read_le32(ino.raw_iblock + 13 * 4), 2, rem, blks);
    if (rem > 0) collect_legacy_indirect(dev, sb, read_le32(ino.raw_iblock + 14 * 4), 3, rem, blks);

    if (rem > 0) out.missing_subtree = true;

    uint64_t bytes_left = ino.size;
    for (uint64_t b : blks) {
        if (bytes_left == 0) break;
        uint64_t chunk = std::min<uint64_t>(sb.block_size, bytes_left);
        if (b == 0) {
            out.runs.push_back({0, chunk, true});
        } else {
            uint64_t off = b * sb.block_size;
            if (!out.runs.empty() && !out.runs.back().is_sparse &&
                out.runs.back().disk_offset + out.runs.back().length == off) {
                out.runs.back().length += chunk;
            } else {
                out.runs.push_back({off, chunk, false});
            }
        }
        out.mapped_bytes += chunk;
        bytes_left -= chunk;
    }
    return out;
}

void parse_directory_block(const uint8_t* block,
                           uint32_t block_size,
                           uint32_t max_inode,
                           uint32_t default_parent_ino,
                           bool from_journal,
                           bool parent_is_deleted,
                           std::vector<Ext4DirEntry>& out_entries) {
    uint32_t parent_ino = default_parent_ino;
    if (block_size >= 12) {
        uint32_t first_ino = read_le32(block);
        uint16_t first_rec = read_le16(block + 4);
        uint8_t first_nlen = block[6];
        if (first_ino > 0 && first_ino <= max_inode && first_rec >= 12 &&
            first_nlen == 1 && block[8] == '.') {
            parent_ino = first_ino;
        }
    }

    uint32_t offset = 0;
    while (offset + 8 <= block_size) {
        uint32_t ino = read_le32(block + offset);
        uint16_t rec_len = read_le16(block + offset + 4);
        uint8_t name_len = block[offset + 6];
        uint8_t file_type = block[offset + 7];

        if (rec_len < 8 || (rec_len & 3) != 0 || offset + rec_len > block_size) {
            break;
        }

        uint32_t actual_len = 8;
        if (ino > 0 && ino <= max_inode && name_len > 0 && 8u + name_len <= rec_len) {
            bool valid_name = true;
            for (uint8_t i = 0; i < name_len; ++i) {
                uint8_t c = block[offset + 8 + i];
                if (c == 0 || c == '/') { valid_name = false; break; }
            }
            if (valid_name) {
                std::string name(reinterpret_cast<const char*>(block + offset + 8), name_len);
                if (name != "." && name != "..") {
                    Ext4DirEntry de;
                    de.parent_inode = parent_ino;
                    de.child_inode = ino;
                    de.file_type = file_type;
                    de.name = std::move(name);
                    de.is_deleted = parent_is_deleted;
                    de.from_journal = from_journal;
                    out_entries.push_back(std::move(de));
                }
                actual_len = (8u + name_len + 3u) & ~3u;
            }
        }

        // Inspect slack space for deleted directory entries swallowed by preceding rec_len
        uint32_t slack_pos = offset + actual_len;
        uint32_t end_pos = offset + rec_len;
        while (slack_pos + 12 <= end_pos) {
            uint32_t del_ino = read_le32(block + slack_pos);
            uint16_t del_rec = read_le16(block + slack_pos + 4);
            uint8_t del_nlen = block[slack_pos + 6];
            uint8_t del_ftype = block[slack_pos + 7];

            bool ok = (del_ino > 0 && del_ino <= max_inode &&
                       del_nlen > 0 && del_ftype <= 7 &&
                       del_rec >= 8 && (del_rec & 3) == 0 &&
                       slack_pos + 8u + del_nlen <= end_pos);
            if (ok) {
                for (uint8_t i = 0; i < del_nlen; ++i) {
                    uint8_t c = block[slack_pos + 8 + i];
                    if (c == 0 || c == '/' || c < 0x20) { ok = false; break; }
                }
            }

            if (ok) {
                std::string dname(reinterpret_cast<const char*>(block + slack_pos + 8), del_nlen);
                if (dname != "." && dname != "..") {
                    Ext4DirEntry de;
                    de.parent_inode = parent_ino;
                    de.child_inode = del_ino;
                    de.file_type = del_ftype;
                    de.name = std::move(dname);
                    de.is_deleted = true;
                    de.from_journal = from_journal;
                    out_entries.push_back(std::move(de));
                }
                uint32_t step = (8u + del_nlen + 3u) & ~3u;
                slack_pos += std::max<uint32_t>(step, 4);
            } else {
                slack_pos += 4;
            }
        }

        offset += rec_len;
    }
}

// Fast exact block-allocation verification across ALL blocks of all non-sparse runs
void check_run_overwrites(const std::vector<uint8_t>& bitmap,
                          uint32_t block_size,
                          const std::vector<DataRun>& runs,
                          uint64_t& overwritten_out,
                          uint64_t& total_blocks_out) {
    overwritten_out = 0;
    total_blocks_out = 0;
    if (bitmap.empty() || block_size == 0) return;

    const size_t bmp_bytes = bitmap.size();
    for (const auto& r : runs) {
        if (r.is_sparse || r.length == 0) continue;
        uint64_t start_blk = r.disk_offset / block_size;
        uint64_t cnt = (r.length + block_size - 1) / block_size;
        total_blocks_out += cnt;

        uint64_t b = start_blk;
        uint64_t end_b = start_blk + cnt;

        // Leading unaligned bits
        while (b < end_b && (b & 7ULL) != 0) {
            uint64_t idx = b >> 3;
            if (idx >= bmp_bytes) break;
            if (bitmap[idx] & (1u << (b & 7ULL))) ++overwritten_out;
            ++b;
        }
        // Bulk byte/popcount scan (handles 45 GB = 1.4 MB of bitmap in <1 ms!)
        while (b + 8 <= end_b) {
            uint64_t idx = b >> 3;
            if (idx >= bmp_bytes) break;
            uint8_t v = bitmap[idx];
            if (v != 0) {
                overwritten_out += static_cast<uint64_t>(std::popcount(v));
            }
            b += 8;
        }
        // Trailing bits
        while (b < end_b) {
            uint64_t idx = b >> 3;
            if (idx >= bmp_bytes) break;
            if (bitmap[idx] & (1u << (b & 7ULL))) ++overwritten_out;
            ++b;
        }
    }
}

bool read_first_bytes(const BlockDevice& dev,
                      const std::vector<DataRun>& runs,
                      const std::vector<uint8_t>& inline_data,
                      uint8_t* out,
                      size_t max_len,
                      size_t& out_len) {
    out_len = 0;
    if (!inline_data.empty()) {
        out_len = std::min(max_len, inline_data.size());
        std::memcpy(out, inline_data.data(), out_len);
        return out_len > 0;
    }
    for (const auto& run : runs) {
        if (out_len >= max_len) break;
        size_t need = std::min<size_t>(max_len - out_len, static_cast<size_t>(run.length));
        if (run.is_sparse) {
            std::memset(out + out_len, 0, need);
            out_len += need;
        } else {
            size_t got = dev.read_at(run.disk_offset, out + out_len, need);
            out_len += got;
            if (got < need) break;
        }
    }
    return out_len > 0;
}

} // namespace

Ext4ScanResult Ext4Scanner::scan(const BlockDevice& dev,
                                 const ScanOptions& options,
                                 const ProgressCallback& progress_cb,
                                 const FileDiscoveredCallback& file_cb,
                                 const std::atomic<bool>& cancel_flag) {
    Ext4ScanResult result;
    if (!parse_superblock(dev, result.superblock)) {
        return result;
    }
    result.is_valid_ext4 = true;
    result.block_size = result.superblock.block_size;
    const auto& sb = result.superblock;

    auto groups = read_group_descriptors(dev, sb);
    if (groups.empty()) return result;

    // 1. Load block & inode allocation bitmaps (cap at 512 MiB bitmap = ~16 TB at 4K blocks)
    uint64_t bitmap_bytes = (sb.blocks_count + 7) / 8;
    bool load_block_bitmap = (bitmap_bytes <= 512ULL * 1024 * 1024);
    if (load_block_bitmap) {
        result.allocated_block_bitmap.assign(static_cast<size_t>(bitmap_bytes), 0);
    }

    std::vector<uint8_t> inode_alloc_bitmap((sb.inodes_count + 7) / 8 + 1, 0);
    std::vector<uint8_t> tmp_bmp(sb.block_size);

    for (uint32_t g = 0; g < groups.size(); ++g) {
        if (cancel_flag.load(std::memory_order_relaxed)) return result;

        if (load_block_bitmap && groups[g].block_bitmap > 0 && groups[g].block_bitmap < sb.blocks_count) {
            if (dev.read_exact(groups[g].block_bitmap * sb.block_size, tmp_bmp.data(), sb.block_size)) {
                uint64_t grp_first_blk = static_cast<uint64_t>(g) * sb.blocks_per_group + sb.first_data_block;
                uint64_t grp_blks = std::min<uint64_t>(sb.blocks_per_group,
                                                       sb.blocks_count > grp_first_blk ? sb.blocks_count - grp_first_blk : 0);
                for (uint64_t b = 0; b < grp_blks; ++b) {
                    if (tmp_bmp[b >> 3] & (1u << (b & 7u))) {
                        uint64_t abs_b = grp_first_blk + b;
                        if ((abs_b >> 3) < result.allocated_block_bitmap.size()) {
                            result.allocated_block_bitmap[abs_b >> 3] |= static_cast<uint8_t>(1u << (abs_b & 7u));
                        }
                    }
                }
            }
        }

        if (groups[g].inode_bitmap > 0 && groups[g].inode_bitmap < sb.blocks_count) {
            if (dev.read_exact(groups[g].inode_bitmap * sb.block_size, tmp_bmp.data(), sb.block_size)) {
                uint32_t grp_first_ino = g * sb.inodes_per_group + 1;
                uint32_t grp_inos = std::min<uint32_t>(sb.inodes_per_group,
                                                       sb.inodes_count >= grp_first_ino ? sb.inodes_count - grp_first_ino + 1 : 0);
                for (uint32_t i = 0; i < grp_inos; ++i) {
                    if (tmp_bmp[i >> 3] & (1u << (i & 7u))) {
                        uint32_t abs_ino = grp_first_ino + i;
                        inode_alloc_bitmap[abs_ino >> 3] |= static_cast<uint8_t>(1u << (abs_ino & 7u));
                    }
                }
            }
        }
    }

    auto is_inode_allocated = [&](uint32_t ino) -> bool {
        if (ino == 0 || ino > sb.inodes_count) return false;
        return (inode_alloc_bitmap[ino >> 3] & (1u << (ino & 7u))) != 0;
    };

    auto read_live_inode = [&](uint32_t ino_num, Ext4Inode& out) -> bool {
        if (ino_num == 0 || ino_num > sb.inodes_count) return false;
        uint32_t g = (ino_num - 1) / sb.inodes_per_group;
        uint32_t idx = (ino_num - 1) % sb.inodes_per_group;
        if (g >= groups.size() || groups[g].inode_table == 0) return false;
        uint64_t off = groups[g].inode_table * sb.block_size + static_cast<uint64_t>(idx) * sb.inode_size;
        std::vector<uint8_t> raw(sb.inode_size);
        if (!dev.read_exact(off, raw.data(), raw.size())) return false;
        out = parse_ext4_inode(raw.data(), raw.size(), ino_num);
        return true;
    };

    // 2. Scan JBD2 Journal (if present & enabled)
    JournalScanResult journal;
    if (options.scan_ext4_journal && (sb.feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL)) {
        Ext4Inode j_ino;
        if (read_live_inode(sb.journal_inum, j_ino) && j_ino.size > 0) {
            auto j_runs = extract_inode_runs(dev, sb, j_ino, nullptr);
            if (!j_runs.runs.empty()) {
                journal = Jbd2JournalScanner::scan(dev, sb, groups, j_runs.runs, progress_cb, cancel_flag);
                result.journal_transactions = journal.transactions_scanned;
            }
        }
    }

    if (cancel_flag.load(std::memory_order_relaxed)) return result;

    // 3. Scan all inode tables across all block groups
    std::unordered_map<uint32_t, Ext4Inode> live_inodes;
    std::unordered_map<uint32_t, Ext4Inode> deleted_inodes;
    // Historical snapshots of inodes whose inode number was later REUSED by a new live file!
    std::vector<Ext4Inode> reused_historical_inodes;
    std::vector<Ext4DirEntry> all_dir_entries;

    uint32_t ipb = sb.block_size / sb.inode_size;
    uint32_t itable_blocks = (sb.inodes_per_group + ipb - 1) / ipb;
    std::vector<uint8_t> itable_buf(static_cast<size_t>(itable_blocks) * sb.block_size);

    for (uint32_t g = 0; g < groups.size(); ++g) {
        if (cancel_flag.load(std::memory_order_relaxed)) return result;

        if (progress_cb && (g & 7) == 0) {
            ScanProgress p;
            p.phase = options.live_files_only
                      ? "Scanning ext4 inode tables for existing files..."
                      : "Scanning ext4 inode tables & directories...";
            p.fraction = 0.70 * (static_cast<double>(g) / std::max<size_t>(1, groups.size()));
            p.bytes_scanned = static_cast<uint64_t>(g) * sb.blocks_per_group * sb.block_size;
            p.total_bytes = sb.blocks_count * sb.block_size;
            if (options.live_files_only) {
                p.files_found = live_inodes.size();
            } else {
                p.files_found = deleted_inodes.size() + (options.include_live_files ? live_inodes.size() : 0);
            }
            progress_cb(p);
        }

        if (groups[g].inode_table == 0) continue;
        if (!dev.read_exact(groups[g].inode_table * sb.block_size, itable_buf.data(), itable_buf.size())) {
            continue;
        }

        uint32_t base_ino = g * sb.inodes_per_group + 1;
        uint32_t count = std::min<uint32_t>(sb.inodes_per_group,
                                            sb.inodes_count >= base_ino ? sb.inodes_count - base_ino + 1 : 0);

        for (uint32_t i = 0; i < count; ++i) {
            uint32_t ino_num = base_ino + i;
            if (ino_num < sb.first_ino && ino_num != 2) continue;

            const uint8_t* raw = itable_buf.data() + static_cast<size_t>(i) * sb.inode_size;
            Ext4Inode ino = parse_ext4_inode(raw, sb.inode_size, ino_num);
            bool alloc = is_inode_allocated(ino_num);

            bool is_live = alloc && ino.dtime == 0 && ino.links_count > 0 && ino.mode != 0;
            bool is_deleted_live_table = (!is_live) && (ino.dtime != 0 || ino.mode != 0);

            if (is_live) {
                live_inodes[ino_num] = ino;

                // On a live mounted root partition (e.g. /dev/nvme0n1p2), deleted inodes are often
                // reused quickly by new system/cache files. Check journal history for a DIFFERENT
                // pre-reuse file that previously occupied this inode number!
                auto hit = journal.historical_inodes.find(ino_num);
                if (hit != journal.historical_inodes.end()) {
                    for (const auto& hist : hit->second) {
                        bool clearly_different =
                            (hist.ctime != ino.ctime && hist.mtime != ino.mtime &&
                             std::memcmp(hist.raw_iblock, ino.raw_iblock, 60) != 0);
                        if (clearly_different && hist.has_valid_block_map()) {
                            reused_historical_inodes.push_back(hist);
                        }
                    }
                }
            } else {
                auto jit = journal.recovered_inodes.find(ino_num);
                if (jit != journal.recovered_inodes.end()) {
                    Ext4Inode restored = jit->second;
                    if (ino.dtime != 0 && restored.dtime == 0) restored.dtime = ino.dtime;
                    // Prefer whichever has a valid block map and more allocated blocks!
                    if (ino.has_valid_block_map() &&
                        (!restored.has_valid_block_map() || ino.blocks_512 > restored.blocks_512)) {
                        restored = ino;
                    }
                    deleted_inodes[ino_num] = restored;
                } else if (is_deleted_live_table) {
                    deleted_inodes[ino_num] = ino;
                }
            }
        }
    }

    // Include any journal-recovered inodes whose live slot was completely zeroed out
    for (const auto& [ino_num, j_ino] : journal.recovered_inodes) {
        if (ino_num < sb.first_ino && ino_num != 2) continue;
        if (live_inodes.find(ino_num) == live_inodes.end() &&
            deleted_inodes.find(ino_num) == deleted_inodes.end()) {
            deleted_inodes[ino_num] = j_ino;
        }
    }

    // 4. Parse all directory blocks (live dirs, deleted dirs, AND journaled dir blocks!)
    //    Also build physical block -> owning directory inode map so journaled secondary/HTree
    //    directory blocks (which lack ".") resolve back to their exact full parent path!
    std::unordered_map<uint64_t, uint32_t> dir_block_to_inode;
    std::vector<uint8_t> dir_blk_buf(sb.block_size);

    auto scan_dir_inode = [&](uint32_t dir_ino, const Ext4Inode& ino, bool is_deleted_dir) {
        auto er = extract_inode_runs(dev, sb, ino, &journal.extent_blocks);
        for (const auto& run : er.runs) {
            if (run.is_sparse) continue;
            uint64_t off = 0;
            while (off + sb.block_size <= run.length) {
                uint64_t phys_blk = (run.disk_offset + off) / sb.block_size;
                dir_block_to_inode[phys_blk] = dir_ino;
                if (dev.read_exact(run.disk_offset + off, dir_blk_buf.data(), sb.block_size)) {
                    parse_directory_block(dir_blk_buf.data(), sb.block_size, sb.inodes_count,
                                          dir_ino, ino.from_journal, is_deleted_dir, all_dir_entries);
                }
                off += sb.block_size;
            }
        }
    };

    for (const auto& [ino_num, ino] : live_inodes) {
        if (ino.is_directory()) scan_dir_inode(ino_num, ino, false);
    }
    for (const auto& [ino_num, ino] : deleted_inodes) {
        if (ino.is_directory()) scan_dir_inode(ino_num, ino, true);
    }
    for (const auto& jdir : journal.dir_blocks) {
        if (jdir.data.size() == sb.block_size) {
            uint32_t owner_dir = 0;
            auto dit = dir_block_to_inode.find(jdir.fs_block_num);
            if (dit != dir_block_to_inode.end()) owner_dir = dit->second;
            parse_directory_block(jdir.data.data(), sb.block_size, sb.inodes_count,
                                  owner_dir, true, true, all_dir_entries);
        }
    }

    // 5. Build parent -> child name maps (keep ALL distinct deleted entries per inode!)
    struct ParentLink {
        uint32_t parent_inode = 0;
        std::string name;
        bool is_deleted = false;
        bool from_journal = false;
        uint8_t file_type = 0;
    };
    std::unordered_map<uint32_t, ParentLink> live_links;
    std::unordered_map<uint32_t, std::vector<ParentLink>> deleted_links;

    for (const auto& de : all_dir_entries) {
        if (de.child_inode == 0 || de.name.empty()) continue;
        if (de.child_inode == de.parent_inode) continue;

        if (!de.is_deleted && !de.from_journal) {
            live_links[de.child_inode] = {de.parent_inode, de.name, false, false, de.file_type};
        } else {
            auto& vec = deleted_links[de.child_inode];
            bool exists = false;
            for (auto& e : vec) {
                if (e.name == de.name && (e.parent_inode == de.parent_inode || e.parent_inode == 0)) {
                    if (e.parent_inode == 0 && de.parent_inode != 0) e.parent_inode = de.parent_inode;
                    exists = true;
                    break;
                }
            }
            if (!exists && vec.size() < 8) {
                vec.push_back({de.parent_inode, de.name, true, de.from_journal, de.file_type});
            }
        }
    }

    auto resolve_from_link = [&](uint32_t parent_ino, const std::string& leaf_name) -> std::string {
        std::vector<std::string> parts;
        parts.push_back(leaf_name);
        std::unordered_set<uint32_t> visited;
        uint32_t cur = parent_ino;
        bool reached_root = false;

        for (int depth = 0; depth < 64; ++depth) {
            if (cur == 2) {
                reached_root = true;
                break;
            }
            if (cur == 0 || !visited.insert(cur).second) break;

            const ParentLink* link = nullptr;
            auto lit = live_links.find(cur);
            if (lit != live_links.end()) {
                link = &lit->second;
            } else {
                auto dit = deleted_links.find(cur);
                if (dit != deleted_links.end() && !dit->second.empty()) {
                    // Prefer link with non-zero parent
                    link = &dit->second.front();
                    for (const auto& cand : dit->second) {
                        if (cand.parent_inode != 0) { link = &cand; break; }
                    }
                }
            }
            if (!link) break;
            parts.push_back(link->name);
            cur = link->parent_inode;
        }

        std::reverse(parts.begin(), parts.end());
        std::string full = reached_root ? "" : "/[Recovered Folders]";
        for (const auto& p : parts) full += "/" + p;
        return full;
    };

    auto resolve_best_path = [&](uint32_t ino_num, bool prefer_deleted,
                                 bool exclude_live_name, std::string& filename_out) -> std::string {
        const ParentLink* chosen = nullptr;
        auto lit = live_links.find(ino_num);

        if (prefer_deleted) {
            auto dit = deleted_links.find(ino_num);
            if (dit != deleted_links.end()) {
                for (const auto& cand : dit->second) {
                    if (exclude_live_name && lit != live_links.end() &&
                        cand.name == lit->second.name && cand.parent_inode == lit->second.parent_inode) {
                        continue;
                    }
                    if (!chosen || (chosen->parent_inode == 0 && cand.parent_inode != 0)) {
                        chosen = &cand;
                    }
                }
            }
            if (!chosen && !exclude_live_name && lit != live_links.end()) {
                chosen = &lit->second;
            }
        } else {
            if (lit != live_links.end()) chosen = &lit->second;
            else {
                auto dit = deleted_links.find(ino_num);
                if (dit != deleted_links.end() && !dit->second.empty()) chosen = &dit->second.front();
            }
        }

        if (!chosen) return "";
        filename_out = chosen->name;
        return resolve_from_link(chosen->parent_inode, chosen->name);
    };

    // 6. Emit recovered deleted files (and optionally live files) with live UI callback!
    uint64_t next_id = 1;
    std::unordered_set<uint32_t> emitted_inodes;
    std::set<std::pair<uint32_t, std::string>> emitted_inode_paths;
    std::vector<uint8_t> head_buf(4096);

    auto push_file = [&](RecoveredFile rf) {
        if (file_cb) file_cb(rf);
        result.files.push_back(std::move(rf));
    };

    auto emit_inode = [&](uint32_t ino_num, const Ext4Inode& ino, bool is_deleted, bool is_reused_hist) {
        if (!ino.is_regular()) return;
        if (ino.size == 0 && !ino.has_valid_block_map()) return;

        RecoveredFile rf;
        rf.id = next_id++;
        rf.inode = ino_num;
        rf.size_bytes = ino.size;
        rf.mtime = ino.mtime;
        rf.dtime = ino.dtime;
        rf.is_deleted = is_deleted;
        rf.is_directory = false;

        ExtentTreeResult er = extract_inode_runs(dev, sb, ino, &journal.extent_blocks,
                                                 &rf.inline_data, is_deleted);
        rf.runs = std::move(er.runs);
        rf.mapped_bytes = er.mapped_bytes;
        rf.incomplete_extents = er.missing_subtree || (rf.size_bytes > 0 && rf.mapped_bytes < rf.size_bytes);
        rf.has_data = !rf.runs.empty() || !rf.inline_data.empty();

        // If inode size was zeroed on unlink but extents still survived, calculate size from runs
        if (rf.size_bytes == 0 && !rf.runs.empty()) {
            uint64_t sum = 0;
            for (const auto& r : rf.runs) sum += r.length;
            rf.size_bytes = sum;
            rf.mapped_bytes = sum;
        }

        if (!rf.runs.empty()) {
            for (const auto& r : rf.runs) {
                if (!r.is_sparse) {
                    rf.primary_offset = r.disk_offset;
                    break;
                }
            }
            if (is_deleted && !result.allocated_block_bitmap.empty()) {
                check_run_overwrites(result.allocated_block_bitmap, sb.block_size, rf.runs,
                                     rf.overwritten_blocks, rf.total_data_blocks);
                rf.possibly_overwritten = (rf.overwritten_blocks > 0);
            }
        }

        std::string fname;
        std::string fpath = resolve_best_path(ino_num, is_deleted, is_reused_hist, fname);

        size_t head_len = 0;
        ContentClassification cls;
        if (rf.has_data && (is_deleted || options.detect_text_without_ext) &&
            read_first_bytes(dev, rf.runs, rf.inline_data, head_buf.data(), head_buf.size(), head_len)) {
            cls = classify_file_content(head_buf.data(), head_len, fname);
        } else {
            cls = classify_by_filename_only(fname);
        }

        rf.detected_type = cls.type_name;
        rf.suggested_ext = cls.extension;
        rf.category = cls.category;

        if (!fpath.empty()) {
            rf.name = fname;
            rf.full_path = fpath;
            if (fname.find('.') == std::string::npos && !rf.detected_type.empty() &&
                rf.detected_type.find("no ext") == std::string::npos) {
                rf.detected_type += " (no ext)";
            }
            if (!is_deleted) {
                rf.source = RecoverySource::Ext4LiveFile;
            } else if (ino.from_journal) {
                rf.source = RecoverySource::Ext4JournalRestored;
            } else {
                rf.source = RecoverySource::Ext4DeletedInode;
            }
        } else {
            if (!rf.has_data) return;
            std::string ext = cls.extension;
            rf.name = "inode_" + std::to_string(ino_num) + ext;
            rf.full_path = std::string("/[Orphaned Inodes]/") + file_category_name(rf.category) + "/" + rf.name;
            rf.source = ino.from_journal ? RecoverySource::Ext4JournalRestored : RecoverySource::Ext4OrphanInode;
        }

        if (is_deleted && !rf.has_data && fpath.empty()) return;

        emitted_inodes.insert(ino_num);
        emitted_inode_paths.insert({ino_num, rf.full_path});
        push_file(std::move(rf));
    };

    const size_t total_emit_work =
        (options.live_files_only ? 0 : (deleted_inodes.size() + reused_historical_inodes.size())) +
        ((options.include_live_files || options.live_files_only) ? live_inodes.size() : 0);
    size_t processed_emit = 0;
    auto report_emit_progress = [&](const char* phase_label) {
        ++processed_emit;
        if (progress_cb && ((processed_emit & 511u) == 0 || processed_emit == total_emit_work)) {
            ScanProgress p;
            p.phase = phase_label;
            p.fraction = 0.70 + 0.30 * (static_cast<double>(processed_emit) / std::max<size_t>(1, total_emit_work));
            p.bytes_scanned = sb.blocks_count * sb.block_size;
            p.total_bytes = sb.blocks_count * sb.block_size;
            p.files_found = result.files.size();
            progress_cb(p);
        }
    };

    if (!options.live_files_only) {
        for (const auto& [ino_num, ino] : deleted_inodes) {
            if (cancel_flag.load(std::memory_order_relaxed)) break;
            emit_inode(ino_num, ino, true, false);
            report_emit_progress("Processing deleted ext4 inodes...");
        }

        // Emit pre-reuse journal snapshots for inodes that were recycled on a busy live partition
        for (const auto& hist : reused_historical_inodes) {
            if (cancel_flag.load(std::memory_order_relaxed)) break;
            emit_inode(hist.inode_num, hist, true, true);
            report_emit_progress("Processing ext4 journal snapshots...");
        }

        // Emit deleted directory entries whose inodes were wiped OR reused by a different live file!
        for (const auto& [child_ino, vec] : deleted_links) {
            if (cancel_flag.load(std::memory_order_relaxed)) break;
            auto lit = live_links.find(child_ino);
            for (const auto& link : vec) {
                if (link.file_type == EXT4_FT_DIR) continue;
                // Skip if this exact (parent, name) is currently a live file
                if (lit != live_links.end() &&
                    lit->second.name == link.name && lit->second.parent_inode == link.parent_inode) {
                    continue;
                }
                std::string fpath = resolve_from_link(link.parent_inode, link.name);
                if (fpath.empty()) continue;
                if (emitted_inode_paths.count({child_ino, fpath})) continue;
                // Skip if we already emitted a recoverable inode with this inode number and no live conflict
                if (emitted_inodes.count(child_ino) && lit == live_links.end()) continue;

                RecoveredFile rf;
                rf.id = next_id++;
                rf.inode = child_ino;
                rf.name = link.name;
                rf.full_path = fpath;
                rf.size_bytes = 0;
                rf.is_deleted = true;
                rf.has_data = false;
                rf.possibly_overwritten = true;
                rf.source = RecoverySource::Ext4DirSlack;
                auto cls = classify_by_filename_only(link.name);
                rf.detected_type = cls.type_name + (lit != live_links.end()
                                                    ? " (inode reused - metadata only)"
                                                    : " (inode wiped - metadata only)");
                rf.suggested_ext = cls.extension;
                rf.category = cls.category;
                emitted_inode_paths.insert({child_ino, fpath});
                push_file(std::move(rf));
            }
        }
    }

    if (options.include_live_files || options.live_files_only) {
        for (const auto& [ino_num, ino] : live_inodes) {
            if (cancel_flag.load(std::memory_order_relaxed)) break;
            emit_inode(ino_num, ino, false, false);
            report_emit_progress("Listing existing ext4 files...");
        }
    }

    return result;
}

size_t Ext4Scanner::stitch_orphan_extent_blocks(const BlockDevice& dev,
                                                const Ext4Superblock& sb,
                                                const std::vector<uint8_t>& alloc_bitmap,
                                                const std::vector<OrphanExtentBlock>& orphan_blocks,
                                                std::vector<RecoveredFile>& files) {
    if (orphan_blocks.empty() || !sb.valid) return 0;

    // Pre-extract end logical block for each orphan leaf block so we can match HEAD/MIDDLE gaps exactly
    struct IndexedOrphan {
        const OrphanExtentBlock* ob = nullptr;
        uint32_t first_logical = 0;
        uint32_t end_logical = 0;
    };
    std::unordered_map<uint32_t, std::vector<IndexedOrphan>> by_logical;
    by_logical.reserve(orphan_blocks.size());
    for (const auto& ob : orphan_blocks) {
        uint32_t end_l = ob.first_logical;
        if (ob.active_entries > 0 && ob.data.size() >= 12u + ob.active_entries * 12u) {
            const uint8_t* le = ob.data.data() + 12 + (ob.active_entries - 1) * 12;
            uint32_t lb = read_le32(le);
            uint16_t ll = read_le16(le + 4);
            uint32_t eff = (ll > 32768) ? (ll - 32768) : ll;
            end_l = lb + eff;
        }
        by_logical[ob.first_logical].push_back({&ob, ob.first_logical, end_l});
    }

    size_t improved = 0;

    for (auto& f : files) {
        if (!f.is_deleted || !f.incomplete_extents || f.inode == 0 || f.size_bytes == 0 || f.runs.empty()) {
            continue;
        }
        uint64_t total_file_blocks = (f.size_bytes + sb.block_size - 1) / sb.block_size;

        // Collect all missing logical gaps (both sparse head/middle gaps and tail gap)
        std::vector<std::pair<uint64_t, uint64_t>> gaps;
        uint64_t logical_cursor = 0;
        for (const auto& r : f.runs) {
            uint64_t r_blks = (r.length + sb.block_size - 1) / sb.block_size;
            if (r.is_sparse) {
                gaps.push_back({logical_cursor, logical_cursor + r_blks});
            }
            logical_cursor += r_blks;
        }
        if (logical_cursor < total_file_blocks) {
            gaps.push_back({logical_cursor, total_file_blocks});
        }
        if (gaps.empty()) continue;

        // Convert existing non-sparse runs into ExtentLeaf list so we can merge stitched gaps cleanly
        std::vector<ExtentLeaf> all_leaves;
        logical_cursor = 0;
        for (const auto& r : f.runs) {
            uint64_t r_blks = (r.length + sb.block_size - 1) / sb.block_size;
            if (!r.is_sparse && r_blks > 0) {
                uint64_t phys = r.disk_offset / sb.block_size;
                uint64_t left = r_blks;
                uint64_t lcur = logical_cursor;
                while (left > 0) {
                    uint32_t chunk = static_cast<uint32_t>(std::min<uint64_t>(left, 32768ULL));
                    all_leaves.push_back({static_cast<uint32_t>(lcur), phys, chunk, false});
                    lcur += chunk;
                    phys += chunk;
                    left -= chunk;
                }
            }
            logical_cursor += r_blks;
        }

        std::unordered_set<uint64_t> used_orphan_blks;
        bool file_improved = false;

        for (auto [gap_start, gap_end] : gaps) {
            uint64_t cur = gap_start;
            int guard = 0;
            while (cur < gap_end && guard++ < 64) {
                auto it = by_logical.find(static_cast<uint32_t>(cur));
                if (it == by_logical.end()) break;

                const OrphanExtentBlock* best = nullptr;
                for (const auto& cand : it->second) {
                    if (used_orphan_blks.count(cand.ob->fs_block)) continue;
                    // For a head gap starting at 0, require exact end_logical == gap_end to prevent
                    // accidentally stitching another file's leaf block!
                    if (cur == 0 && gap_end < total_file_blocks) {
                        if (cand.end_logical != gap_end) continue;
                    }
                    if (!best || cand.ob->active_entries > best->active_entries) {
                        best = cand.ob;
                    }
                }
                if (!best || best->data.size() != sb.block_size) break;
                used_orphan_blks.insert(best->fs_block);

                std::vector<ExtentLeaf> stitched;
                std::unordered_set<uint64_t> visited;
                bool sub_missing = false;
                collect_extents_recursive(dev, sb, best->data.data(), sb.block_size,
                                          0, 1, true, total_file_blocks, gap_end,
                                          nullptr, visited, stitched, sub_missing);
                if (stitched.empty()) break;

                uint64_t advanced = cur;
                for (const auto& lf : stitched) {
                    if (lf.logical_block >= cur && lf.logical_block < gap_end) {
                        all_leaves.push_back(lf);
                        uint64_t end = static_cast<uint64_t>(lf.logical_block) + lf.block_count;
                        if (end > advanced) advanced = end;
                    }
                }
                if (advanced <= cur) break;
                cur = advanced;
                file_improved = true;
            }
        }

        if (file_improved) {
            std::sort(all_leaves.begin(), all_leaves.end(),
                      [](const ExtentLeaf& a, const ExtentLeaf& b) {
                          return a.logical_block < b.logical_block;
                      });

            f.runs.clear();
            f.mapped_bytes = 0;
            uint64_t expected_logical = 0;
            uint64_t file_bytes_left = f.size_bytes;

            for (const auto& leaf : all_leaves) {
                if (file_bytes_left == 0) break;
                if (leaf.logical_block < expected_logical) continue;

                if (leaf.logical_block > expected_logical) {
                    uint64_t hole = (leaf.logical_block - expected_logical) * sb.block_size;
                    if (hole > file_bytes_left) hole = file_bytes_left;
                    f.runs.push_back({0, hole, true});
                    file_bytes_left -= hole;
                }
                if (file_bytes_left == 0) break;

                uint64_t rbytes = static_cast<uint64_t>(leaf.block_count) * sb.block_size;
                if (rbytes > file_bytes_left) rbytes = file_bytes_left;

                if (leaf.unwritten) {
                    f.runs.push_back({0, rbytes, true});
                } else {
                    uint64_t phys_off = leaf.physical_block * sb.block_size;
                    if (!f.runs.empty() && !f.runs.back().is_sparse &&
                        f.runs.back().disk_offset + f.runs.back().length == phys_off) {
                        f.runs.back().length += rbytes;
                    } else {
                        f.runs.push_back({phys_off, rbytes, false});
                    }
                }
                f.mapped_bytes += rbytes;
                file_bytes_left -= rbytes;
                expected_logical = static_cast<uint64_t>(leaf.logical_block) + leaf.block_count;
            }

            ++improved;
            f.incomplete_extents = (file_bytes_left > 0 || f.mapped_bytes < f.size_bytes);
            if (!alloc_bitmap.empty()) {
                check_run_overwrites(alloc_bitmap, sb.block_size, f.runs,
                                     f.overwritten_blocks, f.total_data_blocks);
                f.possibly_overwritten = (f.overwritten_blocks > 0);
            }
        }
    }

    return improved;
}

std::string Ext4Scanner::inspect_inode_diagnostics(const BlockDevice& dev, uint32_t inode_num) {
    std::ostringstream out;
    Ext4Superblock sb;
    if (!parse_superblock(dev, sb)) {
        return "Not a valid ext4 filesystem.\n";
    }
    auto groups = read_group_descriptors(dev, sb);
    if (inode_num == 0 || inode_num > sb.inodes_count) {
        return "Inode out of range (1.." + std::to_string(sb.inodes_count) + ").\n";
    }

    out << "=== Ext4 Inode " << inode_num << " Forensic Diagnostic ===\n";
    out << "Volume: \"" << sb.volume_name << "\" | Block size: " << sb.block_size
        << " | Blocks: " << sb.blocks_count << " | Inode size: " << sb.inode_size
        << " | 64-bit: " << (sb.is_64bit ? "yes" : "no") << "\n\n";

    auto dump_inode = [&](const std::string& label, const Ext4Inode& ino,
                          const std::unordered_map<uint64_t, JournalExtentSnapshot>* jext) {
        out << "--- " << label << " ---\n";
        out << "  mode=0x" << std::hex << ino.mode << std::dec
            << " links=" << ino.links_count
            << " size=" << ino.size << " (" << format_bytes(ino.size) << ")"
            << " blocks_512=" << ino.blocks_512
            << " dtime=" << ino.dtime << " (" << format_unix_time(ino.dtime) << ")"
            << " mtime=" << ino.mtime << " (" << format_unix_time(ino.mtime) << ")"
            << " flags=0x" << std::hex << ino.flags << std::dec << "\n";

        uint16_t magic = read_le16(ino.raw_iblock);
        uint16_t entries = read_le16(ino.raw_iblock + 2);
        uint16_t max_ent = read_le16(ino.raw_iblock + 4);
        uint16_t depth = read_le16(ino.raw_iblock + 6);
        uint32_t gen = read_le32(ino.raw_iblock + 8);
        out << "  extent_hdr: magic=0x" << std::hex << magic << std::dec
            << " entries=" << entries << "/" << max_ent
            << " depth=" << depth << " gen=" << gen << "\n";

        for (int s = 0; s < 4; ++s) {
            const uint8_t* p = ino.raw_iblock + 12 + s * 12;
            uint32_t f0 = read_le32(p + 0);
            uint32_t f1 = read_le32(p + 4);
            uint32_t f2 = read_le32(p + 8);
            if (depth == 0) {
                uint16_t len = read_le16(p + 4);
                uint64_t phys = (static_cast<uint64_t>(read_le16(p + 6)) << 32) | read_le32(p + 8);
                out << "    slot[" << s << "]" << (s >= entries ? " (SLACK)" : "")
                    << ": ee_block=" << f0 << " ee_len=" << len << " phys=" << phys << "\n";
            } else {
                uint64_t leaf_blk = (static_cast<uint64_t>(read_le16(p + 8)) << 32) | f1;
                out << "    slot[" << s << "]" << (s >= entries ? " (SLACK)" : "")
                    << ": ei_block=" << f0 << " child_blk=" << leaf_blk << " (raw f2=0x"
                    << std::hex << f2 << std::dec << ")";
                if (leaf_blk > 0 && leaf_blk < sb.blocks_count) {
                    if (jext) {
                        auto jit = jext->find(leaf_blk);
                        if (jit != jext->end()) {
                            out << " [IN JOURNAL: entries=" << jit->second.entries
                                << " depth=" << jit->second.depth << "]";
                        }
                    }
                    std::vector<uint8_t> cb(sb.block_size);
                    if (dev.read_exact(leaf_blk * sb.block_size, cb.data(), sb.block_size)) {
                        uint16_t cm = read_le16(cb.data());
                        uint16_t ce = read_le16(cb.data() + 2);
                        uint16_t cmax = read_le16(cb.data() + 4);
                        uint16_t cd = read_le16(cb.data() + 6);
                        out << " [ON DISK: magic=0x" << std::hex << cm << std::dec
                            << " entries=" << ce << "/" << cmax << " depth=" << cd << "]";
                        if (cm == EXT4_EXTENT_MAGIC && cd == 0) {
                            // Show first 3 and last non-zero slots
                            int non_zero = 0;
                            uint32_t last_l = 0;
                            uint16_t last_len = 0;
                            uint64_t last_p = 0;
                            for (uint16_t k = 0; k < cmax; ++k) {
                                const uint8_t* ep = cb.data() + 12 + k * 12;
                                uint32_t eb = read_le32(ep);
                                uint16_t el = read_le16(ep + 4);
                                uint64_t eph = (static_cast<uint64_t>(read_le16(ep + 6)) << 32) | read_le32(ep + 8);
                                if (eph != 0) {
                                    ++non_zero;
                                    last_l = eb; last_len = el; last_p = eph;
                                }
                            }
                            out << " (non_zero_slots=" << non_zero
                                << ", first_L=" << read_le32(cb.data() + 12)
                                << ", last_L=" << last_l << " len=" << last_len << " phys=" << last_p << ")";
                        }
                    }
                }
                out << "\n";
            }
        }
    };

    // Read live inode
    uint32_t g = (inode_num - 1) / sb.inodes_per_group;
    uint32_t idx = (inode_num - 1) % sb.inodes_per_group;
    if (g < groups.size() && groups[g].inode_table > 0) {
        std::vector<uint8_t> raw(sb.inode_size);
        uint64_t off = groups[g].inode_table * sb.block_size + static_cast<uint64_t>(idx) * sb.inode_size;
        if (dev.read_exact(off, raw.data(), raw.size())) {
            Ext4Inode live = parse_ext4_inode(raw.data(), raw.size(), inode_num);
            dump_inode("LIVE INODE TABLE", live, nullptr);
        }
    }

    // Scan journal for this inode & extent blocks
    std::atomic<bool> cancel{false};
    JournalScanResult jres;
    if (sb.feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) {
        uint32_t jg = (sb.journal_inum - 1) / sb.inodes_per_group;
        uint32_t jidx = (sb.journal_inum - 1) % sb.inodes_per_group;
        if (jg < groups.size() && groups[jg].inode_table > 0) {
            std::vector<uint8_t> jraw(sb.inode_size);
            if (dev.read_exact(groups[jg].inode_table * sb.block_size +
                               static_cast<uint64_t>(jidx) * sb.inode_size,
                               jraw.data(), jraw.size())) {
                Ext4Inode jino = parse_ext4_inode(jraw.data(), jraw.size(), sb.journal_inum);
                auto jruns = extract_inode_runs(dev, sb, jino, nullptr);
                jres = Jbd2JournalScanner::scan(dev, sb, groups, jruns.runs, nullptr, cancel);
            }
        }
    }

    out << "\nJournal transactions scanned: " << jres.transactions_scanned
        << " | Journal extent blocks cached: " << jres.extent_blocks.size() << "\n";

    auto jit = jres.recovered_inodes.find(inode_num);
    if (jit != jres.recovered_inodes.end()) {
        dump_inode("JOURNAL BEST SNAPSHOT", jit->second, &jres.extent_blocks);
        auto er = extract_inode_runs(dev, sb, jit->second, &jres.extent_blocks, nullptr, true);
        out << "  => Extracted runs: " << er.runs.size()
            << " | mapped_bytes: " << er.mapped_bytes << " (" << format_bytes(er.mapped_bytes) << ")"
            << " | missing_subtree: " << (er.missing_subtree ? "YES" : "NO") << "\n";
        if (!er.runs.empty()) {
            uint64_t total_len = 0;
            for (const auto& r : er.runs) total_len += r.length;
            out << "  => First run: offset=0x" << std::hex << er.runs.front().disk_offset << std::dec
                << " len=" << format_bytes(er.runs.front().length)
                << " | Last run: offset=0x" << std::hex << er.runs.back().disk_offset << std::dec
                << " len=" << format_bytes(er.runs.back().length)
                << " | Total run span=" << format_bytes(total_len) << "\n";
        }
    } else {
        out << "  (Inode " << inode_num << " not found in JBD2 journal)\n";
    }

    // List all journal extent blocks with depth == 0, showing their full logical range [first_L .. end_L)
    if (!jres.extent_blocks.empty()) {
        out << "\n--- Journal Depth-0 Extent Leaf Blocks (" << jres.extent_blocks.size() << " total) ---\n";
        // Find missing gap target from journal best snapshot if available
        uint32_t target_end_l = 0;
        if (jit != jres.recovered_inodes.end()) {
            uint16_t d = read_le16(jit->second.raw_iblock + 6);
            uint16_t e = read_le16(jit->second.raw_iblock + 2);
            if (d >= 1 && e >= 2) {
                target_end_l = read_le32(jit->second.raw_iblock + 12 + 12); // slot[1].ei_block
            }
        }
        int shown = 0;
        for (const auto& [fblk, snap] : jres.extent_blocks) {
            if (snap.depth != 0 || snap.data.size() < 24) continue;
            uint32_t fl = read_le32(snap.data.data() + 12);
            uint32_t end_l = fl;
            if (snap.entries > 0) {
                const uint8_t* last_e = snap.data.data() + 12 + (snap.entries - 1) * 12;
                uint32_t lb = read_le32(last_e);
                uint16_t ll = read_le16(last_e + 4);
                uint32_t eff_l = (ll > 32768) ? (ll - 32768) : ll;
                end_l = lb + eff_l;
            }
            bool exact_match = (target_end_l > 0 && fl == 0 && end_l == target_end_l);
            if (exact_match || fl == 0 || shown < 25) {
                out << "  fs_blk=" << fblk << " entries=" << snap.entries
                    << " seq=" << snap.sequence
                    << " range=[" << fl << " .. " << end_l << ")"
                    << " (" << format_bytes(static_cast<uint64_t>(end_l - fl) * sb.block_size) << ")";
                if (exact_match) out << "  <=== EXACT MATCH FOR MISSING HEAD!";
                out << "\n";
                ++shown;
            }
        }
    }

    // Also check if slot[0]'s child_blk (e.g. 147015679) is allocated in block bitmap and inspect its header
    if (jit != jres.recovered_inodes.end() && read_le16(jit->second.raw_iblock + 6) >= 1) {
        const uint8_t* s0 = jit->second.raw_iblock + 12;
        uint64_t cblk0 = (static_cast<uint64_t>(read_le16(s0 + 8)) << 32) | read_le32(s0 + 4);
        if (cblk0 > 0 && cblk0 < sb.blocks_count) {
            uint32_t bg = static_cast<uint32_t>((cblk0 - sb.first_data_block) / sb.blocks_per_group);
            uint32_t bi = static_cast<uint32_t>((cblk0 - sb.first_data_block) % sb.blocks_per_group);
            bool is_alloc = false;
            if (bg < groups.size() && groups[bg].block_bitmap > 0) {
                std::vector<uint8_t> bmp(sb.block_size);
                if (dev.read_exact(groups[bg].block_bitmap * sb.block_size, bmp.data(), sb.block_size)) {
                    is_alloc = (bmp[bi >> 3] & (1u << (bi & 7u))) != 0;
                }
            }
            out << "\n--- Missing child_blk " << cblk0 << " Status ---\n";
            out << "  Allocated in block bitmap: " << (is_alloc ? "YES (reused by another file/metadata!)" : "NO (free/unallocated)") << "\n";
            uint8_t head64[64]{};
            if (dev.read_exact(cblk0 * sb.block_size, head64, sizeof(head64))) {
                auto cls = classify_file_content(head64, sizeof(head64));
                out << "  Current on-disk content guess: " << cls.type_name << "\n";
                out << "  First 32 bytes hex: ";
                for (int b = 0; b < 32; ++b) {
                    out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(head64[b]) << " ";
                }
                out << std::dec << "\n";
            }
        }
    }

    return out.str();
}

} // namespace oer
