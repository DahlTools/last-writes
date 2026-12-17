// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/jbd2_journal.hpp"
#include "core/endian_utils.hpp"

#include <algorithm>
#include <cstring>

namespace oer {

namespace {

constexpr uint32_t JBD2_MAGIC_NUMBER = 0xC03B3998U;

constexpr uint32_t JBD2_DESCRIPTOR_BLOCK  = 1;
constexpr uint32_t JBD2_SUPERBLOCK_V1     = 3;
constexpr uint32_t JBD2_SUPERBLOCK_V2     = 4;

constexpr uint32_t JBD2_FLAG_ESCAPE    = 1;
constexpr uint32_t JBD2_FLAG_SAME_UUID = 2;
constexpr uint32_t JBD2_FLAG_LAST_TAG  = 8;

constexpr uint32_t JBD2_FEATURE_INCOMPAT_64BIT   = 0x02;
constexpr uint32_t JBD2_FEATURE_INCOMPAT_CSUM_V2 = 0x08;
constexpr uint32_t JBD2_FEATURE_INCOMPAT_CSUM_V3 = 0x10;

// Wrap-safe JBD2 32-bit sequence comparison
inline bool seq_ge(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) >= 0;
}

bool read_journal_block(const BlockDevice& dev,
                        const std::vector<DataRun>& runs,
                        uint64_t logical_block,
                        uint32_t block_size,
                        uint8_t* out_buf) {
    uint64_t target = logical_block * block_size;
    uint64_t cur = 0;
    for (const auto& run : runs) {
        if (target >= cur && target + block_size <= cur + run.length) {
            if (run.is_sparse) {
                std::memset(out_buf, 0, block_size);
                return true;
            }
            return dev.read_exact(run.disk_offset + (target - cur), out_buf, block_size);
        }
        cur += run.length;
    }
    return false;
}

bool find_inode_table_block(const Ext4Superblock& sb,
                            const std::vector<Ext4GroupDesc>& groups,
                            uint64_t fs_block,
                            uint32_t& first_inode_out,
                            uint32_t& inodes_per_block_out) {
    if (sb.inode_size == 0 || sb.block_size < sb.inode_size) return false;
    uint32_t ipb = sb.block_size / sb.inode_size;
    uint32_t itable_blocks = (sb.inodes_per_group + ipb - 1) / ipb;

    for (uint32_t g = 0; g < groups.size(); ++g) {
        uint64_t start = groups[g].inode_table;
        if (start == 0) continue;
        if (fs_block >= start && fs_block < start + itable_blocks) {
            uint64_t blk_offset = fs_block - start;
            first_inode_out = g * sb.inodes_per_group + static_cast<uint32_t>(blk_offset * ipb) + 1;
            inodes_per_block_out = ipb;
            return true;
        }
    }
    return false;
}

bool looks_like_dir_block(const uint8_t* buf, uint32_t block_size, uint32_t max_inode) {
    if (block_size < 16) return false;
    uint32_t offset = 0;
    int valid_entries = 0;
    bool has_dot = false;

    while (offset + 8 <= block_size) {
        uint32_t ino = read_le32(buf + offset);
        uint16_t rec_len = read_le16(buf + offset + 4);
        uint8_t name_len = buf[offset + 6];
        uint8_t file_type = buf[offset + 7];

        if (rec_len < 8 || (rec_len & 3) != 0 || offset + rec_len > block_size) {
            return false;
        }
        if (ino > max_inode) return false;
        if (ino != 0) {
            if (name_len == 0 || 8u + name_len > rec_len) return false;
            if (file_type > 7) return false;
            for (uint8_t i = 0; i < name_len; ++i) {
                uint8_t c = buf[offset + 8 + i];
                if (c == 0 || c == '/' || c < 0x20) return false;
            }
            if (name_len == 1 && buf[offset + 8] == '.') has_dot = true;
            ++valid_entries;
        }
        offset += rec_len;
    }
    return offset == block_size && (valid_entries >= 1 || has_dot);
}

bool parse_extent_block_header(const uint8_t* buf, uint32_t block_size,
                               uint64_t max_fs_blocks,
                               uint16_t& entries_out, uint16_t& depth_out) {
    if (block_size < 24) return false;
    uint16_t magic = read_le16(buf);
    uint16_t entries = read_le16(buf + 2);
    uint16_t max_entries = read_le16(buf + 4);
    uint16_t depth = read_le16(buf + 6);
    if (magic != EXT4_EXTENT_MAGIC) return false;
    if (depth > 5) return false;
    if (max_entries == 0 || entries > max_entries) return false;
    if (12ULL + static_cast<uint64_t>(max_entries) * 12ULL > block_size) return false;
    if (entries == 0) {
        // Also retain emptied extent blocks (eh_entries == 0) if they still hold intact
        // ghost physical block pointers in slot 0 (e.g. after ext4_ext_rm_leaf zeroed ee_len)!
        uint16_t expected_max = static_cast<uint16_t>((block_size - 12) / 12);
        if (max_entries != expected_max) return false;
        uint64_t phys0 = (static_cast<uint64_t>(read_le16(buf + 18)) << 32) | read_le32(buf + 20);
        if (phys0 == 0 || phys0 >= max_fs_blocks) return false;
    }
    entries_out = entries;
    depth_out = depth;
    return true;
}

// Score an inode snapshot so an intact pre-deletion (or pre-truncation) snapshot ALWAYS
// beats a partially-truncated or zeroed post-deletion snapshot!
// Note: Linux ext4 leaves magic 0xF30A with eh_entries == 0 when truncating, and truncates
// huge multi-extent-block files (e.g. >42.5 GiB) across multiple journal commits!
bool is_better_journal_inode(const Ext4Inode& cand, const Ext4Inode& exist,
                             uint32_t cand_seq, uint32_t exist_seq) {
    bool cand_has_map = cand.has_valid_block_map();
    bool exist_has_map = exist.has_valid_block_map();

    // Any snapshot with actual block pointers/extents beats an empty/wiped inode
    if (cand_has_map != exist_has_map) return cand_has_map;

    bool cand_live = (cand.links_count > 0 && cand.dtime == 0);
    bool exist_live = (exist.links_count > 0 && exist.dtime == 0);
    if (cand_live != exist_live) return cand_live;

    // Both have valid block maps (and same live/unlinked state):
    // Prefer the snapshot with MORE allocated blocks (blocks_512) and MORE extent entries,
    // so mid-truncation snapshots NEVER overwrite the full pre-truncation extent tree!
    if (cand.blocks_512 != exist.blocks_512) return cand.blocks_512 > exist.blocks_512;
    if (cand.extent_depth() != exist.extent_depth()) return cand.extent_depth() > exist.extent_depth();
    if (cand.extent_entries_count() != exist.extent_entries_count()) {
        return cand.extent_entries_count() > exist.extent_entries_count();
    }
    if (cand.size != exist.size) return cand.size > exist.size;

    return seq_ge(cand_seq, exist_seq);
}

// Keep distinct historical versions of an inode (e.g. if an inode number was reused by a new file)
void record_historical_inode(std::vector<Ext4Inode>& history, const Ext4Inode& parsed) {
    if (!parsed.has_valid_block_map() || !parsed.is_regular()) return;

    // Group by (ctime, mode) or matching first extent bytes to represent the same file incarnation
    for (auto& existing : history) {
        bool same_incarnation = (existing.ctime == parsed.ctime && existing.mode == parsed.mode) ||
                                (existing.mtime == parsed.mtime && existing.size == parsed.size);
        if (same_incarnation) {
            if (parsed.blocks_512 > existing.blocks_512 ||
                parsed.extent_entries_count() > existing.extent_entries_count() ||
                (parsed.links_count > 0 && existing.links_count == 0)) {
                existing = parsed;
            }
            return;
        }
    }
    if (history.size() < 4) {
        history.push_back(parsed);
    }
}

} // namespace

JournalScanResult Jbd2JournalScanner::scan(const BlockDevice& dev,
                                           const Ext4Superblock& sb,
                                           const std::vector<Ext4GroupDesc>& groups,
                                           const std::vector<DataRun>& journal_runs,
                                           const ProgressCallback& progress_cb,
                                           const std::atomic<bool>& cancel_flag) {
    JournalScanResult result;
    if (journal_runs.empty()) return result;

    uint64_t total_journal_bytes = 0;
    for (const auto& r : journal_runs) total_journal_bytes += r.length;
    if (total_journal_bytes < sb.block_size * 2) return result;

    std::vector<uint8_t> jsb_buf(sb.block_size);
    if (!read_journal_block(dev, journal_runs, 0, sb.block_size, jsb_buf.data())) {
        return result;
    }

    uint32_t magic = read_be32(jsb_buf.data());
    uint32_t blocktype = read_be32(jsb_buf.data() + 4);
    if (magic != JBD2_MAGIC_NUMBER ||
        (blocktype != JBD2_SUPERBLOCK_V1 && blocktype != JBD2_SUPERBLOCK_V2)) {
        return result;
    }

    uint32_t j_blocksize = read_be32(jsb_buf.data() + 12);
    uint32_t j_maxlen = read_be32(jsb_buf.data() + 16);
    uint32_t j_first = read_be32(jsb_buf.data() + 20);
    uint32_t j_incompat = (blocktype == JBD2_SUPERBLOCK_V2) ? read_be32(jsb_buf.data() + 40) : 0;

    if (j_blocksize < 1024 || j_blocksize > 65536) j_blocksize = sb.block_size;
    uint64_t max_blocks_in_runs = total_journal_bytes / j_blocksize;
    if (j_maxlen == 0 || j_maxlen > max_blocks_in_runs) {
        j_maxlen = static_cast<uint32_t>(max_blocks_in_runs);
    }
    if (j_first == 0 || j_first >= j_maxlen) j_first = 1;

    bool has_64bit = (j_incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
    bool has_csum_v3 = (j_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
    bool has_csum_v2 = (j_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) != 0;

    size_t tag_size = 8;
    if (has_csum_v3) {
        tag_size = 16;
    } else if (has_64bit) {
        tag_size = 12;
    }
    size_t desc_limit = (has_csum_v2 || has_csum_v3) ? (j_blocksize - 4) : j_blocksize;

    std::unordered_map<uint32_t, uint32_t> inode_best_seq;
    std::vector<uint8_t> blk_buf(j_blocksize);
    std::vector<uint8_t> data_buf(j_blocksize);

    auto next_jblk = [&](uint32_t b) -> uint32_t {
        ++b;
        if (b >= j_maxlen) b = j_first;
        return b;
    };

    uint32_t jblk = j_first;
    uint32_t scanned = 0;

    while (scanned < j_maxlen - j_first) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;

        if (progress_cb && (scanned & 255) == 0) {
            ScanProgress p;
            p.phase = "Analyzing ext4 JBD2 journal...";
            p.fraction = static_cast<double>(scanned) / std::max<uint32_t>(1, j_maxlen - j_first);
            p.bytes_scanned = static_cast<uint64_t>(scanned) * j_blocksize;
            p.total_bytes = static_cast<uint64_t>(j_maxlen - j_first) * j_blocksize;
            p.files_found = result.recovered_inodes.size();
            progress_cb(p);
        }

        if (!read_journal_block(dev, journal_runs, jblk, j_blocksize, blk_buf.data())) {
            jblk = next_jblk(jblk);
            ++scanned;
            continue;
        }

        uint32_t h_magic = read_be32(blk_buf.data());
        uint32_t h_type = read_be32(blk_buf.data() + 4);
        uint32_t h_seq = read_be32(blk_buf.data() + 8);

        if (h_magic != JBD2_MAGIC_NUMBER || h_type != JBD2_DESCRIPTOR_BLOCK) {
            jblk = next_jblk(jblk);
            ++scanned;
            continue;
        }

        ++result.transactions_scanned;

        size_t pos = 12;
        uint32_t data_jblk = next_jblk(jblk);
        uint32_t data_blocks_consumed = 0;

        while (pos + tag_size <= desc_limit) {
            uint64_t fs_blk = 0;
            uint32_t flags = 0;

            if (has_csum_v3) {
                uint32_t lo = read_be32(blk_buf.data() + pos);
                flags = read_be32(blk_buf.data() + pos + 4);
                uint32_t hi = read_be32(blk_buf.data() + pos + 8);
                fs_blk = (static_cast<uint64_t>(hi) << 32) | lo;
            } else {
                uint32_t lo = read_be32(blk_buf.data() + pos);
                uint16_t fl = read_be16(blk_buf.data() + pos + 6);
                flags = fl;
                if (has_64bit) {
                    uint32_t hi = read_be32(blk_buf.data() + pos + 8);
                    fs_blk = (static_cast<uint64_t>(hi) << 32) | lo;
                } else {
                    fs_blk = lo;
                }
            }

            pos += tag_size;
            if ((flags & JBD2_FLAG_SAME_UUID) == 0) {
                pos += 16;
            }

            if (fs_blk < sb.blocks_count &&
                read_journal_block(dev, journal_runs, data_jblk, j_blocksize, data_buf.data())) {
                if (flags & JBD2_FLAG_ESCAPE) {
                    data_buf[0] = 0xC0;
                    data_buf[1] = 0x3B;
                    data_buf[2] = 0x39;
                    data_buf[3] = 0x98;
                }
                ++result.metadata_blocks_scanned;

                uint32_t first_ino = 0, ipb = 0;
                uint16_t ext_entries = 0, ext_depth = 0;

                if (find_inode_table_block(sb, groups, fs_blk, first_ino, ipb)) {
                    for (uint32_t i = 0; i < ipb; ++i) {
                        uint32_t ino_num = first_ino + i;
                        if (ino_num == 0 || ino_num > sb.inodes_count) break;
                        const uint8_t* raw = data_buf.data() + i * sb.inode_size;
                        Ext4Inode parsed = parse_ext4_inode(raw, sb.inode_size, ino_num);
                        if (parsed.mode == 0) continue;
                        parsed.from_journal = true;

                        record_historical_inode(result.historical_inodes[ino_num], parsed);

                        auto it = result.recovered_inodes.find(ino_num);
                        if (it == result.recovered_inodes.end()) {
                            result.recovered_inodes[ino_num] = parsed;
                            inode_best_seq[ino_num] = h_seq;
                        } else if (is_better_journal_inode(parsed, it->second, h_seq, inode_best_seq[ino_num])) {
                            it->second = parsed;
                            inode_best_seq[ino_num] = h_seq;
                        }
                    }
                } else if (parse_extent_block_header(data_buf.data(), j_blocksize, sb.blocks_count,
                                                     ext_entries, ext_depth)) {
                    // CRITICAL: Never let a partially-truncated extent block overwrite an intact one!
                    auto eit = result.extent_blocks.find(fs_blk);
                    bool keep = (eit == result.extent_blocks.end()) ||
                                (ext_entries > eit->second.entries) ||
                                (ext_entries == eit->second.entries && ext_depth > eit->second.depth) ||
                                (ext_entries == eit->second.entries && ext_depth == eit->second.depth &&
                                 seq_ge(h_seq, eit->second.sequence));
                    if (keep) {
                        result.extent_blocks[fs_blk] = {ext_entries, ext_depth, h_seq, data_buf};
                    }
                } else if (looks_like_dir_block(data_buf.data(), j_blocksize, sb.inodes_count)) {
                    JournalBlockSnapshot snap;
                    snap.fs_block_num = fs_blk;
                    snap.sequence = h_seq;
                    snap.data = data_buf;
                    result.dir_blocks.push_back(std::move(snap));
                }
            }

            data_jblk = next_jblk(data_jblk);
            ++data_blocks_consumed;

            if (flags & JBD2_FLAG_LAST_TAG) break;
            if (scanned + 1 + data_blocks_consumed >= j_maxlen - j_first) break;
        }

        jblk = data_jblk;
        scanned += 1 + data_blocks_consumed;
    }

    return result;
}

} // namespace oer
