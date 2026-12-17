// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/fat32_scanner.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <ctime>
#include <queue>
#include <unordered_set>

namespace oer {

namespace {

bool parse_fat32_vbr(const uint8_t* vbr, uint64_t dev_size, Fat32BootInfo& info) {
    if (vbr[510] != 0x55 || vbr[511] != 0xAA) return false;
    if (std::memcmp(vbr + 0x52, "FAT32", 5) != 0) return false;

    uint16_t bps = read_le16(vbr + 0x0B);
    uint8_t spc = vbr[0x0D];
    uint16_t rsvd = read_le16(vbr + 0x0E);
    uint8_t num_fats = vbr[0x10];
    uint16_t root_ents = read_le16(vbr + 0x11);
    uint16_t fat_sz16 = read_le16(vbr + 0x16);
    uint32_t tot_sec32 = read_le32(vbr + 0x20);
    uint32_t fat_sz32 = read_le32(vbr + 0x24);
    uint32_t root_clus = read_le32(vbr + 0x2C);

    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0) return false;
    if (spc == 0 || (spc & (spc - 1)) != 0) return false;
    if (rsvd == 0 || num_fats == 0 || num_fats > 4) return false;
    if (root_ents != 0 || fat_sz16 != 0 || fat_sz32 == 0) return false;
    if (root_clus < 2) return false;

    uint32_t csize = static_cast<uint32_t>(bps) * spc;
    uint64_t fat_off = static_cast<uint64_t>(rsvd) * bps;
    uint64_t fat_bytes = static_cast<uint64_t>(fat_sz32) * bps;
    uint64_t data_off = (static_cast<uint64_t>(rsvd) + static_cast<uint64_t>(num_fats) * fat_sz32) * bps;
    if (data_off >= dev_size) return false;

    uint64_t vol_bytes = (tot_sec32 > 0)
        ? std::min<uint64_t>(static_cast<uint64_t>(tot_sec32) * bps, dev_size)
        : dev_size;
    if (vol_bytes <= data_off) return false;

    uint64_t total_clus = (vol_bytes - data_off) / csize;
    if (total_clus == 0 || root_clus >= total_clus + 2) return false;

    char lbl[12]{};
    std::memcpy(lbl, vbr + 0x47, 11);
    std::string vol_lbl(lbl);
    while (!vol_lbl.empty() && vol_lbl.back() == ' ') vol_lbl.pop_back();

    info.bytes_per_sector = bps;
    info.sectors_per_cluster = spc;
    info.cluster_size = csize;
    info.fat_offset_bytes = fat_off;
    info.fat_size_bytes = fat_bytes;
    info.data_offset_bytes = data_off;
    info.total_clusters = static_cast<uint32_t>(std::min<uint64_t>(total_clus, 0x0FFFFFF0ULL));
    info.root_cluster = root_clus;
    info.volume_label = vol_lbl;
    info.valid = true;
    return true;
}

inline uint64_t fat32_cluster_offset(const Fat32BootInfo& boot, uint32_t cluster) {
    return boot.data_offset_bytes +
           static_cast<uint64_t>(cluster - 2) * static_cast<uint64_t>(boot.cluster_size);
}

uint32_t read_fat32_entry(const BlockDevice& dev, const Fat32BootInfo& boot, uint32_t cluster) {
    uint64_t off = static_cast<uint64_t>(cluster) * 4ULL;
    if (off + 4 > boot.fat_size_bytes) return 0;
    uint8_t raw[4];
    if (!dev.read_exact(boot.fat_offset_bytes + off, raw, 4)) return 0;
    return read_le32(raw) & 0x0FFFFFFFU;
}

uint64_t fat_dos_datetime_to_unix(uint16_t date, uint16_t time) {
    if (date == 0) return 0;
    std::tm t{};
    t.tm_sec  = static_cast<int>((time & 0x1F) * 2);
    t.tm_min  = static_cast<int>((time >> 5) & 0x3F);
    t.tm_hour = static_cast<int>((time >> 11) & 0x1F);
    t.tm_mday = static_cast<int>(date & 0x1F);
    t.tm_mon  = static_cast<int>(((date >> 5) & 0x0F) - 1);
    t.tm_year = static_cast<int>(((date >> 9) & 0x7F) + 80);
    t.tm_isdst = -1;
    std::time_t res = std::mktime(&t);
    return (res > 0) ? static_cast<uint64_t>(res) : 0;
}

std::string utf16_units_to_utf8(const std::vector<uint16_t>& units) {
    std::string out;
    out.reserve(units.size());
    for (size_t i = 0; i < units.size(); ++i) {
        uint32_t cp = units[i];
        if (cp == 0 || cp == 0xFFFF) break;
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < units.size()) {
            uint32_t lo = units[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                ++i;
            }
        }
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

std::vector<uint16_t> extract_lfn_chunk(const uint8_t* ent) {
    std::vector<uint16_t> chars;
    chars.reserve(13);
    static constexpr size_t kOffsets[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    for (size_t off : kOffsets) {
        uint16_t ch = read_le16(ent + off);
        if (ch == 0 || ch == 0xFFFF) break;
        chars.push_back(ch);
    }
    return chars;
}

std::string format_short_83_name(const uint8_t* ent, bool is_deleted) {
    std::string base, ext;
    for (int i = 0; i < 8; ++i) {
        uint8_t c = ent[i];
        if (i == 0 && is_deleted && c == 0xE5) c = '_';
        if (c < 0x20 || c > 0x7E) c = '_';
        base.push_back(static_cast<char>(c));
    }
    while (!base.empty() && base.back() == ' ') base.pop_back();

    for (int i = 8; i < 11; ++i) {
        uint8_t c = ent[i];
        if (c < 0x20 || c > 0x7E) c = '_';
        ext.push_back(static_cast<char>(c));
    }
    while (!ext.empty() && ext.back() == ' ') ext.pop_back();

    // Respect Windows NT case flags (byte 12)
    uint8_t nt_case = ent[12];
    if (nt_case & 0x08) {
        for (char& c : base) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (nt_case & 0x10) {
        for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (ext.empty()) return base;
    return base + "." + ext;
}

std::vector<DataRun> build_fat32_runs(const BlockDevice& dev,
                                      const Fat32BootInfo& boot,
                                      uint32_t first_cluster,
                                      uint64_t file_size,
                                      bool is_directory_hint) {
    std::vector<DataRun> runs;
    if (first_cluster < 2 || first_cluster >= boot.total_clusters + 2) return runs;
    if (file_size == 0 && !is_directory_hint) return runs;

    uint32_t next0 = read_fat32_entry(dev, boot, first_cluster);
    bool fat_active = (next0 >= 2 && next0 < boot.total_clusters + 2) || (next0 >= 0x0FFFFFF8U);

    if (fat_active) {
        std::unordered_set<uint32_t> seen;
        uint32_t cur = first_cluster;
        uint64_t left = file_size;
        bool use_cap = (file_size > 0);
        uint64_t max_steps = use_cap ? ((file_size + boot.cluster_size - 1) / boot.cluster_size + 4) : 4096;
        uint64_t guard = 0;

        while (cur >= 2 && cur < boot.total_clusters + 2 && guard++ < max_steps) {
            if (!seen.insert(cur).second) break;
            uint64_t off = fat32_cluster_offset(boot, cur);
            if (off >= dev.size()) break;
            uint64_t chunk = std::min<uint64_t>(boot.cluster_size, dev.size() - off);
            if (use_cap) chunk = std::min<uint64_t>(chunk, left);

            if (!runs.empty() && runs.back().disk_offset + runs.back().length == off) {
                runs.back().length += chunk;
            } else {
                runs.push_back({off, chunk, false});
            }

            if (use_cap) {
                left -= chunk;
                if (left == 0) break;
            }
            uint32_t nxt = read_fat32_entry(dev, boot, cur);
            if (nxt >= 0x0FFFFFF8U || nxt < 2 || nxt >= boot.total_clusters + 2) break;
            cur = nxt;
        }
        if (!runs.empty()) return runs;
    }

    // Deleted file whose FAT chain was zeroed: assume contiguous run from first_cluster
    uint64_t start_off = fat32_cluster_offset(boot, first_cluster);
    if (start_off < dev.size()) {
        uint64_t avail = dev.size() - start_off;
        uint64_t len = (file_size > 0) ? std::min<uint64_t>(file_size, avail)
                                       : std::min<uint64_t>(boot.cluster_size, avail);
        if (len > 0) runs.push_back({start_off, len, false});
    }
    return runs;
}

} // namespace

bool Fat32Scanner::parse_boot_sector(const BlockDevice& dev, Fat32BootInfo& info_out) {
    info_out = Fat32BootInfo{};
    uint8_t vbr[512];
    if (dev.read_exact(0, vbr, sizeof(vbr)) && parse_fat32_vbr(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = false;
        return true;
    }
    // Backup FAT32 VBR typically lives at sector 6
    if (dev.read_exact(6ULL * 512, vbr, sizeof(vbr)) && parse_fat32_vbr(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = true;
        return true;
    }
    return false;
}

Fat32ScanResult Fat32Scanner::scan(const BlockDevice& dev,
                                   const ScanOptions& options,
                                   const ProgressCallback& progress_cb,
                                   const FileDiscoveredCallback& file_cb,
                                   const std::atomic<bool>& cancel_flag) {
    Fat32ScanResult result;
    if (!parse_boot_sector(dev, result.boot)) return result;
    result.is_valid_fat32 = true;
    result.cluster_size = result.boot.cluster_size;
    const auto& boot = result.boot;

    struct DirTask {
        uint32_t first_cluster = 0;
        bool is_deleted_dir = false;
        std::string path_prefix;
    };

    std::queue<DirTask> q;
    std::unordered_set<uint32_t> visited_dirs;
    q.push({boot.root_cluster, false, ""});
    visited_dirs.insert(boot.root_cluster);

    uint64_t next_id = 1;
    std::vector<uint8_t> head_buf(4096);

    while (!q.empty()) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;

        DirTask task = q.front();
        q.pop();
        ++result.directories_scanned;

        if (progress_cb && (result.directories_scanned & 7) == 1) {
            ScanProgress p;
            p.phase = "Scanning FAT32 directories & deleted LFN entries...";
            p.fraction = 0.25;
            p.bytes_scanned = result.directories_scanned * boot.cluster_size;
            p.total_bytes = dev.size();
            p.files_found = result.files.size();
            progress_cb(p);
        }

        auto dir_runs = build_fat32_runs(dev, boot, task.first_cluster, 0, true);
        if (dir_runs.empty()) continue;

        uint64_t dir_bytes = 0;
        for (const auto& r : dir_runs) dir_bytes += r.length;
        dir_bytes = std::min<uint64_t>(dir_bytes, 16ULL * 1024 * 1024);
        std::vector<uint8_t> dir_buf(static_cast<size_t>(dir_bytes));

        size_t filled = 0;
        for (const auto& r : dir_runs) {
            if (filled >= dir_buf.size()) break;
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(r.length, dir_buf.size() - filled));
            size_t got = dev.read_at(r.disk_offset, dir_buf.data() + filled, chunk);
            filled += got;
            if (got < chunk) break;
        }
        dir_buf.resize(filled);

        // Stack of LFN chunks immediately preceding the next 8.3 entry
        std::vector<std::vector<uint16_t>> lfn_stack;
        uint8_t lfn_checksum = 0;
        bool lfn_deleted_chain = false;
        bool have_lfn = false;

        size_t num_ents = dir_buf.size() / 32;
        for (size_t i = 0; i < num_ents; ++i) {
            const uint8_t* ent = dir_buf.data() + i * 32;
            uint8_t first = ent[0];
            uint8_t attr = ent[11];

            if (first == 0x00) break; // End of directory

            // Long File Name (LFN) entry (both live AND deleted 0xE5 LFN entries!)
            if (attr == 0x0F && ent[12] == 0x00 && read_le16(ent + 26) == 0) {
                bool is_del_lfn = (first == 0xE5);
                uint8_t csum = ent[13];
                if (!have_lfn || csum != lfn_checksum || is_del_lfn != lfn_deleted_chain) {
                    lfn_stack.clear();
                    lfn_checksum = csum;
                    lfn_deleted_chain = is_del_lfn;
                    have_lfn = true;
                }
                lfn_stack.push_back(extract_lfn_chunk(ent));
                continue;
            }

            // Volume label entry
            if (attr & 0x08) {
                lfn_stack.clear();
                have_lfn = false;
                continue;
            }

            bool entry_deleted = (first == 0xE5) || task.is_deleted_dir;
            bool is_dir = (attr & 0x10) != 0;

            std::string fname;
            if (have_lfn && !lfn_stack.empty()) {
                // LFN entries appear in reverse order on disk -> assemble back-to-front
                std::vector<uint16_t> full_utf16;
                for (auto it = lfn_stack.rbegin(); it != lfn_stack.rend(); ++it) {
                    full_utf16.insert(full_utf16.end(), it->begin(), it->end());
                }
                fname = utf16_units_to_utf8(full_utf16);
            }
            lfn_stack.clear();
            have_lfn = false;

            if (fname.empty()) {
                fname = format_short_83_name(ent, first == 0xE5);
            }
            if (fname.empty() || fname == "." || fname == "..") continue;

            uint32_t clus_hi = read_le16(ent + 20);
            uint32_t clus_lo = read_le16(ent + 26);
            uint32_t first_clus = (clus_hi << 16) | clus_lo;
            uint32_t fsize = read_le32(ent + 28);
            uint64_t mtime = fat_dos_datetime_to_unix(read_le16(ent + 24), read_le16(ent + 22));

            std::string full_path = task.path_prefix + "/" + fname;

            if (is_dir) {
                if (entry_deleted && options.live_files_only) continue;
                if (first_clus >= 2 && first_clus < boot.total_clusters + 2 &&
                    visited_dirs.insert(first_clus).second) {
                    q.push({first_clus, entry_deleted, full_path});
                }
                continue;
            }

            if (entry_deleted && options.live_files_only) continue;
            if (!entry_deleted && !options.include_live_files && !options.live_files_only) continue;

            RecoveredFile rf;
            rf.id = next_id++;
            rf.inode = first_clus;
            rf.name = fname;
            rf.full_path = full_path;
            rf.size_bytes = fsize;
            rf.mtime = mtime;
            rf.is_deleted = entry_deleted;
            rf.is_directory = false;
            rf.source = entry_deleted ? RecoverySource::Fat32DeletedEntry : RecoverySource::Fat32LiveFile;

            rf.runs = build_fat32_runs(dev, boot, first_clus, fsize, false);
            for (const auto& r : rf.runs) rf.mapped_bytes += r.length;
            rf.has_data = !rf.runs.empty();
            rf.incomplete_extents = (rf.size_bytes > 0 && rf.mapped_bytes < rf.size_bytes);

            if (!rf.runs.empty()) {
                rf.primary_offset = rf.runs.front().disk_offset;
                if (entry_deleted) {
                    // Verify clusters against FAT32 table (non-zero entry == cluster reallocated!)
                    for (const auto& r : rf.runs) {
                        if (r.is_sparse || r.disk_offset < boot.data_offset_bytes) continue;
                        uint32_t c0 = static_cast<uint32_t>((r.disk_offset - boot.data_offset_bytes) / boot.cluster_size) + 2;
                        uint32_t cnt = static_cast<uint32_t>((r.length + boot.cluster_size - 1) / boot.cluster_size);
                        rf.total_data_blocks += cnt;
                        for (uint32_t ci = 0; ci < cnt; ++ci) {
                            if (read_fat32_entry(dev, boot, c0 + ci) != 0) {
                                ++rf.overwritten_blocks;
                            }
                        }
                    }
                    rf.possibly_overwritten = (rf.overwritten_blocks > 0);
                }
            }

            size_t head_len = 0;
            if (rf.is_deleted && !rf.runs.empty()) {
                size_t need = static_cast<size_t>(std::min<uint64_t>(head_buf.size(), rf.runs.front().length));
                head_len = dev.read_at(rf.runs.front().disk_offset, head_buf.data(), need);
            }
            ContentClassification cls = (head_len > 0)
                ? classify_file_content(head_buf.data(), head_len, fname)
                : classify_by_filename_only(fname);
            rf.detected_type = cls.type_name;
            rf.suggested_ext = cls.extension;
            rf.category = cls.category;
            if (fname.find('.') == std::string::npos && !rf.detected_type.empty() &&
                rf.detected_type.find("no ext") == std::string::npos) {
                rf.detected_type += " (no ext)";
            }

            if (file_cb) file_cb(rf);
            result.files.push_back(std::move(rf));
            if (progress_cb && (result.files.size() & 255u) == 0) {
                ScanProgress p;
                p.phase = options.live_files_only
                          ? "Scanning existing FAT32 files..."
                          : "Scanning FAT32 directories & deleted LFN entries...";
                p.fraction = 0.50;
                p.bytes_scanned = result.directories_scanned * boot.cluster_size;
                p.total_bytes = dev.size();
                p.files_found = result.files.size();
                progress_cb(p);
            }
        }
    }

    return result;
}

} // namespace oer
