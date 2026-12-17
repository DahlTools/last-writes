// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/exfat_scanner.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <ctime>
#include <queue>
#include <unordered_set>

namespace oer {

namespace {

std::string utf16le_to_utf8_exfat(const uint8_t* data, size_t code_units) {
    std::string out;
    out.reserve(code_units);
    for (size_t i = 0; i < code_units; ++i) {
        uint32_t cp = read_le16(data + i * 2);
        if (cp == 0) break;
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < code_units) {
            uint32_t lo = read_le16(data + (i + 1) * 2);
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

uint64_t dos_timestamp_to_unix(uint32_t dos) {
    if (dos == 0) return 0;
    std::tm t{};
    t.tm_sec  = static_cast<int>((dos & 0x1F) * 2);
    t.tm_min  = static_cast<int>((dos >> 5) & 0x3F);
    t.tm_hour = static_cast<int>((dos >> 11) & 0x1F);
    t.tm_mday = static_cast<int>((dos >> 16) & 0x1F);
    t.tm_mon  = static_cast<int>(((dos >> 21) & 0x0F) - 1);
    t.tm_year = static_cast<int>(((dos >> 25) & 0x7F) + 80); // since 1980 -> tm_year since 1900
    t.tm_isdst = -1;
    std::time_t res = std::mktime(&t);
    return (res > 0) ? static_cast<uint64_t>(res) : 0;
}

bool parse_exfat_vbr(const uint8_t* vbr, uint64_t dev_size, ExFatBootInfo& info) {
    if (std::memcmp(vbr + 3, "EXFAT   ", 8) != 0) return false;
    uint8_t bps_shift = vbr[0x6C];
    uint8_t spc_shift = vbr[0x6D];
    if (bps_shift < 9 || bps_shift > 12) return false;
    if (bps_shift + spc_shift > 25) return false;

    uint32_t bps = 1U << bps_shift;
    uint32_t spc = 1U << spc_shift;
    uint32_t csize = bps * spc;

    uint64_t fat_off = static_cast<uint64_t>(read_le32(vbr + 0x50)) * bps;
    uint64_t fat_len = static_cast<uint64_t>(read_le32(vbr + 0x54)) * bps;
    uint64_t heap_off = static_cast<uint64_t>(read_le32(vbr + 0x58)) * bps;
    uint32_t clus_cnt = read_le32(vbr + 0x5C);
    uint32_t root_clus = read_le32(vbr + 0x60);

    if (clus_cnt == 0 || root_clus < 2 || root_clus >= clus_cnt + 2) return false;
    if (heap_off >= dev_size) return false;

    info.bytes_per_sector = bps;
    info.sectors_per_cluster = spc;
    info.cluster_size = csize;
    info.fat_offset_bytes = fat_off;
    info.fat_length_bytes = fat_len;
    info.cluster_heap_offset_bytes = heap_off;
    info.cluster_count = clus_cnt;
    info.root_dir_cluster = root_clus;
    info.valid = true;
    return true;
}

inline uint64_t cluster_to_offset(const ExFatBootInfo& boot, uint32_t cluster) {
    return boot.cluster_heap_offset_bytes +
           static_cast<uint64_t>(cluster - 2) * static_cast<uint64_t>(boot.cluster_size);
}

uint32_t read_fat_entry(const BlockDevice& dev, const ExFatBootInfo& boot, uint32_t cluster) {
    uint64_t pos = static_cast<uint64_t>(cluster) * 4ULL;
    if (pos + 4 > boot.fat_length_bytes) return 0;
    uint8_t raw[4];
    if (!dev.read_exact(boot.fat_offset_bytes + pos, raw, 4)) return 0;
    return read_le32(raw);
}

std::vector<DataRun> build_exfat_runs(const BlockDevice& dev,
                                      const ExFatBootInfo& boot,
                                      uint32_t first_cluster,
                                      uint64_t data_length,
                                      bool no_fat_chain,
                                      bool is_directory_hint) {
    std::vector<DataRun> runs;
    if (first_cluster < 2 || first_cluster >= boot.cluster_count + 2) return runs;
    if (data_length == 0 && !is_directory_hint) return runs;

    uint64_t needed_clusters = (data_length > 0)
        ? ((data_length + boot.cluster_size - 1) / boot.cluster_size)
        : 1;

    // Try following FAT chain if NoFatChain is NOT set and the first FAT entry looks populated
    if (!no_fat_chain) {
        uint32_t next0 = read_fat_entry(dev, boot, first_cluster);
        bool fat_populated = (next0 >= 2 && next0 < boot.cluster_count + 2) || (next0 >= 0xFFFFFFF8U);
        if (fat_populated) {
            std::unordered_set<uint32_t> seen;
            uint32_t cur = first_cluster;
            uint64_t left = data_length;
            bool use_cap = (data_length > 0);
            uint64_t guard = 0;
            uint64_t max_steps = use_cap ? (needed_clusters + 4) : 4096;

            while (cur >= 2 && cur < boot.cluster_count + 2 && guard++ < max_steps) {
                if (!seen.insert(cur).second) break;
                uint64_t off = cluster_to_offset(boot, cur);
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
                uint32_t nxt = read_fat_entry(dev, boot, cur);
                if (nxt >= 0xFFFFFFF8U || nxt < 2 || nxt >= boot.cluster_count + 2) break;
                cur = nxt;
            }
            if (!runs.empty()) return runs;
        }
    }

    // Contiguous run (standard when NoFatChain==1, or when exFAT cleared the FAT chain on delete)
    uint64_t start_off = cluster_to_offset(boot, first_cluster);
    if (start_off < dev.size()) {
        uint64_t max_avail = dev.size() - start_off;
        uint64_t len = (data_length > 0) ? std::min<uint64_t>(data_length, max_avail)
                                         : std::min<uint64_t>(boot.cluster_size, max_avail);
        if (len > 0) {
            runs.push_back({start_off, len, false});
        }
    }
    return runs;
}

void check_exfat_overwrites(const std::vector<uint8_t>& bitmap,
                            const ExFatBootInfo& boot,
                            const std::vector<DataRun>& runs,
                            uint64_t& overwritten_out,
                            uint64_t& total_out) {
    overwritten_out = 0;
    total_out = 0;
    if (bitmap.empty() || boot.cluster_size == 0) return;

    const size_t bmp_bytes = bitmap.size();
    for (const auto& r : runs) {
        if (r.is_sparse || r.length == 0 || r.disk_offset < boot.cluster_heap_offset_bytes) continue;
        uint64_t start_idx = (r.disk_offset - boot.cluster_heap_offset_bytes) / boot.cluster_size;
        uint64_t cnt = (r.length + boot.cluster_size - 1) / boot.cluster_size;
        total_out += cnt;

        uint64_t c = start_idx;
        uint64_t end_c = start_idx + cnt;
        while (c < end_c && (c & 7ULL) != 0) {
            uint64_t bi = c >> 3;
            if (bi >= bmp_bytes) break;
            if (bitmap[bi] & (1u << (c & 7ULL))) ++overwritten_out;
            ++c;
        }
        while (c + 8 <= end_c) {
            uint64_t bi = c >> 3;
            if (bi >= bmp_bytes) break;
            uint8_t v = bitmap[bi];
            if (v != 0) overwritten_out += static_cast<uint64_t>(std::popcount(v));
            c += 8;
        }
        while (c < end_c) {
            uint64_t bi = c >> 3;
            if (bi >= bmp_bytes) break;
            if (bitmap[bi] & (1u << (c & 7ULL))) ++overwritten_out;
            ++c;
        }
    }
}

} // namespace

bool ExFatScanner::parse_boot_sector(const BlockDevice& dev, ExFatBootInfo& info_out) {
    info_out = ExFatBootInfo{};
    uint8_t vbr[512];
    if (dev.read_exact(0, vbr, sizeof(vbr)) && parse_exfat_vbr(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = false;
        return true;
    }
    // Backup VBR lives at sector 12 (offset 12 * 512 = 6144, or 12 * 4096 = 49152)
    if (dev.read_exact(12ULL * 512, vbr, sizeof(vbr)) && parse_exfat_vbr(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = true;
        return true;
    }
    if (dev.read_exact(12ULL * 4096, vbr, sizeof(vbr)) && parse_exfat_vbr(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = true;
        return true;
    }
    return false;
}

ExFatScanResult ExFatScanner::scan(const BlockDevice& dev,
                                   const ScanOptions& options,
                                   const ProgressCallback& progress_cb,
                                   const FileDiscoveredCallback& file_cb,
                                   const std::atomic<bool>& cancel_flag) {
    ExFatScanResult result;
    if (!parse_boot_sector(dev, result.boot)) {
        return result;
    }
    result.is_valid_exfat = true;
    result.cluster_size = result.boot.cluster_size;
    const auto& boot = result.boot;

    struct DirTask {
        uint32_t first_cluster = 0;
        uint64_t data_length = 0;
        bool no_fat_chain = false;
        bool is_deleted_dir = false;
        std::string path_prefix; // "" for root, or "/Folder/Sub"
    };

    std::queue<DirTask> dir_queue;
    std::unordered_set<uint32_t> visited_dirs;
    dir_queue.push({boot.root_dir_cluster, 0, false, false, ""});
    visited_dirs.insert(boot.root_dir_cluster);

    uint64_t next_id = 1;
    std::vector<uint8_t> head_buf(4096);

    while (!dir_queue.empty()) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;

        DirTask task = dir_queue.front();
        dir_queue.pop();
        ++result.directories_scanned;

        if (progress_cb && (result.directories_scanned & 7) == 1) {
            ScanProgress p;
            p.phase = "Scanning exFAT directories & deleted entries...";
            p.fraction = 0.25;
            p.bytes_scanned = result.directories_scanned * boot.cluster_size;
            p.total_bytes = dev.size();
            p.files_found = result.files.size();
            progress_cb(p);
        }

        auto dir_runs = build_exfat_runs(dev, boot, task.first_cluster, task.data_length,
                                         task.no_fat_chain, true);
        if (dir_runs.empty()) continue;

        uint64_t dir_total_bytes = 0;
        for (const auto& r : dir_runs) dir_total_bytes += r.length;
        // Cap a single directory read at 32 MiB to prevent runaway on corrupt chains
        dir_total_bytes = std::min<uint64_t>(dir_total_bytes, 32ULL * 1024 * 1024);
        std::vector<uint8_t> dir_buf(static_cast<size_t>(dir_total_bytes));

        size_t filled = 0;
        for (const auto& r : dir_runs) {
            if (filled >= dir_buf.size()) break;
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(r.length, dir_buf.size() - filled));
            size_t got = dev.read_at(r.disk_offset, dir_buf.data() + filled, chunk);
            filled += got;
            if (got < chunk) break;
        }
        dir_buf.resize(filled);

        size_t num_entries = dir_buf.size() / 32;
        size_t idx = 0;

        while (idx < num_entries) {
            const uint8_t* ent = dir_buf.data() + idx * 32;
            uint8_t etype = ent[0];

            if (etype == 0x00) {
                // End of used entries in this directory
                break;
            }

            // Root directory special metadata entries:
            if (task.path_prefix.empty() && etype == 0x83) {
                // Volume Label
                uint8_t ccnt = std::min<uint8_t>(ent[1], 11);
                result.boot.volume_label = utf16le_to_utf8_exfat(ent + 2, ccnt);
                ++idx;
                continue;
            }
            if (task.path_prefix.empty() && etype == 0x81) {
                // Allocation Bitmap
                uint32_t bmp_clus = read_le32(ent + 20);
                uint64_t bmp_len = read_le64(ent + 24);
                if (bmp_len > 0 && bmp_len <= 512ULL * 1024 * 1024 && bmp_clus >= 2) {
                    auto bmp_runs = build_exfat_runs(dev, boot, bmp_clus, bmp_len, false, false);
                    result.allocated_cluster_bitmap.assign(static_cast<size_t>(bmp_len), 0);
                    size_t bp = 0;
                    for (const auto& br : bmp_runs) {
                        if (bp >= result.allocated_cluster_bitmap.size()) break;
                        size_t chunk = static_cast<size_t>(
                            std::min<uint64_t>(br.length, result.allocated_cluster_bitmap.size() - bp));
                        bp += dev.read_at(br.disk_offset, result.allocated_cluster_bitmap.data() + bp, chunk);
                    }
                }
                ++idx;
                continue;
            }

            // Live File Entry (0x85) OR Deleted File Entry (0x05)
            if (etype == 0x85 || etype == 0x05) {
                bool entry_deleted = (etype == 0x05) || task.is_deleted_dir;
                uint8_t sec_count = ent[1];
                if (sec_count < 2 || sec_count > 19 || idx + sec_count >= num_entries) {
                    ++idx;
                    continue;
                }

                const uint8_t* stream_ent = dir_buf.data() + (idx + 1) * 32;
                uint8_t expected_stream = (etype == 0x85) ? 0xC0 : 0x40;
                uint8_t expected_name   = (etype == 0x85) ? 0xC1 : 0x41;
                if (stream_ent[0] != expected_stream) {
                    ++idx;
                    continue;
                }

                uint16_t file_attr = read_le16(ent + 4);
                bool is_dir = (file_attr & 0x10) != 0;
                uint64_t mtime = dos_timestamp_to_unix(read_le32(ent + 12));

                uint8_t sec_flags = stream_ent[1];
                bool no_fat_chain = (sec_flags & 0x02) != 0;
                uint8_t name_len = stream_ent[3];
                uint32_t first_clus = read_le32(stream_ent + 20);
                uint64_t data_len = read_le64(stream_ent + 24);
                uint64_t valid_len = read_le64(stream_ent + 8);
                if (data_len == 0 && valid_len > 0) data_len = valid_len;

                // Reconstruct full UTF-16LE filename across all File Name Extension entries
                std::vector<uint8_t> utf16_name;
                utf16_name.reserve(static_cast<size_t>(name_len) * 2);
                bool name_ok = true;
                for (uint8_t s = 2; s <= sec_count; ++s) {
                    const uint8_t* nent = dir_buf.data() + (idx + s) * 32;
                    if (nent[0] != expected_name) {
                        // Allow trailing vendor extensions after name entries
                        break;
                    }
                    utf16_name.insert(utf16_name.end(), nent + 2, nent + 32);
                }
                size_t max_units = std::min<size_t>(name_len, utf16_name.size() / 2);
                std::string fname = (name_ok && max_units > 0)
                    ? utf16le_to_utf8_exfat(utf16_name.data(), max_units)
                    : "";

                idx += static_cast<size_t>(sec_count) + 1;

                if (fname.empty() || fname == "." || fname == "..") continue;
                std::string full_path = task.path_prefix + "/" + fname;

                if (is_dir) {
                    if (entry_deleted && options.live_files_only) continue;
                    if (first_clus >= 2 && first_clus < boot.cluster_count + 2 &&
                        visited_dirs.insert(first_clus).second) {
                        dir_queue.push({first_clus, data_len, no_fat_chain, entry_deleted, full_path});
                    }
                    continue;
                }

                if (entry_deleted && options.live_files_only) continue;
                if (!entry_deleted && !options.include_live_files && !options.live_files_only) continue;

                RecoveredFile rf;
                rf.id = next_id++;
                rf.inode = first_clus; // Display starting cluster in the Inode/Cluster column
                rf.name = fname;
                rf.full_path = full_path;
                rf.size_bytes = data_len;
                rf.mtime = mtime;
                rf.is_deleted = entry_deleted;
                rf.is_directory = false;
                rf.source = entry_deleted ? RecoverySource::ExFatDeletedEntry : RecoverySource::ExFatLiveFile;

                rf.runs = build_exfat_runs(dev, boot, first_clus, data_len, no_fat_chain, false);
                for (const auto& r : rf.runs) rf.mapped_bytes += r.length;
                rf.has_data = !rf.runs.empty();
                rf.incomplete_extents = (rf.size_bytes > 0 && rf.mapped_bytes < rf.size_bytes);

                if (!rf.runs.empty()) {
                    rf.primary_offset = rf.runs.front().disk_offset;
                    if (entry_deleted && !result.allocated_cluster_bitmap.empty()) {
                        check_exfat_overwrites(result.allocated_cluster_bitmap, boot, rf.runs,
                                               rf.overwritten_blocks, rf.total_data_blocks);
                        rf.possibly_overwritten = (rf.overwritten_blocks > 0);
                    }
                }

                // Content classification (especially for extensionless files)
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
                              ? "Scanning existing exFAT files..."
                              : "Scanning exFAT directories & deleted entries...";
                    p.fraction = 0.50;
                    p.bytes_scanned = result.directories_scanned * boot.cluster_size;
                    p.total_bytes = dev.size();
                    p.files_found = result.files.size();
                    progress_cb(p);
                }
                continue;
            }

            ++idx;
        }
    }

    return result;
}

} // namespace oer
