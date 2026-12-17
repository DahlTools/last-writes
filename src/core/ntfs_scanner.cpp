// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/ntfs_scanner.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace oer {

namespace {

constexpr uint32_t ATTR_STANDARD_INFORMATION = 0x10;
constexpr uint32_t ATTR_FILE_NAME            = 0x30;
constexpr uint32_t ATTR_VOLUME_NAME          = 0x60;
constexpr uint32_t ATTR_DATA                 = 0x80;
constexpr uint32_t ATTR_END_MARKER           = 0xFFFFFFFFU;

std::string utf16le_to_utf8(const uint8_t* data, size_t code_units) {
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

uint64_t filetime_to_unix(uint64_t ft) {
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (ft < kEpochDiff) return 0;
    return (ft - kEpochDiff) / 10000000ULL;
}

bool parse_vbr_bytes(const uint8_t* vbr, uint64_t dev_size, NtfsBootInfo& info) {
    if (std::memcmp(vbr + 3, "NTFS    ", 8) != 0) return false;

    uint16_t bps = read_le16(vbr + 0x0B);
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0) return false;

    uint8_t spc_raw = vbr[0x0D];
    uint32_t spc = 0;
    if (spc_raw == 0) return false;
    if (spc_raw >= 0xF4) {
        spc = 1U << (256 - spc_raw);
    } else {
        spc = spc_raw;
    }

    uint32_t csize = static_cast<uint32_t>(bps) * spc;
    if (csize < 512 || csize > 64U * 1024 * 1024) return false;

    int8_t mft_raw = static_cast<int8_t>(vbr[0x40]);
    uint32_t mft_rec_sz = 0;
    if (mft_raw < 0) {
        int shift = -mft_raw;
        if (shift < 8 || shift > 16) return false;
        mft_rec_sz = 1U << shift;
    } else if (mft_raw > 0) {
        mft_rec_sz = static_cast<uint32_t>(mft_raw) * csize;
    } else {
        return false;
    }
    if (mft_rec_sz < 512 || mft_rec_sz > 65536) return false;

    uint64_t total_sec = read_le64(vbr + 0x28);
    uint64_t mft_lcn = read_le64(vbr + 0x30);
    uint64_t mftmirr_lcn = read_le64(vbr + 0x38);

    uint64_t total_clusters = (total_sec > 0) ? ((total_sec * bps) / csize) : (dev_size / csize);
    if (total_clusters == 0) total_clusters = dev_size / csize;
    if (mft_lcn == 0 || mft_lcn * csize >= dev_size) return false;

    info.bytes_per_sector = bps;
    info.sectors_per_cluster = spc;
    info.cluster_size = csize;
    info.mft_record_size = mft_rec_sz;
    info.total_sectors = total_sec;
    info.total_clusters = total_clusters;
    info.mft_lcn = mft_lcn;
    info.mftmirr_lcn = mftmirr_lcn;
    info.valid = true;
    return true;
}

bool apply_usa_fixup(uint8_t* rec, size_t rec_size) {
    if (rec_size < 48) return false;
    if (std::memcmp(rec, "FILE", 4) != 0) return false;
    uint16_t usa_off = read_le16(rec + 4);
    uint16_t usa_cnt = read_le16(rec + 6);
    if (usa_cnt < 2 || usa_off + static_cast<size_t>(usa_cnt) * 2 > rec_size) {
        return true; // Tolerate minimal/unfixed records
    }
    uint16_t usn = read_le16(rec + usa_off);
    for (uint16_t i = 1; i < usa_cnt; ++i) {
        size_t sec_end = static_cast<size_t>(i) * 512 - 2;
        if (sec_end + 2 > rec_size) break;
        if (read_le16(rec + sec_end) != usn) {
            return false; // Corrupt/torn MFT record
        }
        rec[sec_end] = rec[usa_off + i * 2];
        rec[sec_end + 1] = rec[usa_off + i * 2 + 1];
    }
    return true;
}

struct NtfsDataChunk {
    uint64_t start_vcn = 0;
    std::vector<DataRun> runs;
};

bool decode_ntfs_data_runs(const uint8_t* runlist,
                           size_t max_len,
                           uint32_t cluster_size,
                           uint64_t total_clusters,
                           std::vector<DataRun>& out_runs) {
    size_t pos = 0;
    int64_t cur_lcn = 0;
    bool ok = true;

    while (pos < max_len) {
        uint8_t hdr = runlist[pos++];
        if (hdr == 0) break;

        uint8_t len_bytes = hdr & 0x0F;
        uint8_t off_bytes = (hdr >> 4) & 0x0F;
        if (len_bytes == 0 || len_bytes > 8 || off_bytes > 8) {
            ok = false;
            break;
        }
        if (pos + len_bytes + off_bytes > max_len) {
            ok = false;
            break;
        }

        uint64_t clus_len = 0;
        for (uint8_t i = 0; i < len_bytes; ++i) {
            clus_len |= static_cast<uint64_t>(runlist[pos + i]) << (i * 8);
        }
        pos += len_bytes;

        if (off_bytes == 0) {
            // Sparse run
            out_runs.push_back({0, clus_len * cluster_size, true});
            continue;
        }

        int64_t delta = 0;
        for (uint8_t i = 0; i < off_bytes; ++i) {
            delta |= static_cast<int64_t>(runlist[pos + i]) << (i * 8);
        }
        // Sign-extend negative relative LCN offsets
        if (runlist[pos + off_bytes - 1] & 0x80) {
            for (uint8_t i = off_bytes; i < 8; ++i) {
                delta |= static_cast<int64_t>(0xFFULL << (i * 8));
            }
        }
        pos += off_bytes;

        cur_lcn += delta;
        if (cur_lcn < 0 || static_cast<uint64_t>(cur_lcn) >= total_clusters ||
            static_cast<uint64_t>(cur_lcn) + clus_len > total_clusters) {
            ok = false;
            break;
        }

        uint64_t disk_off = static_cast<uint64_t>(cur_lcn) * cluster_size;
        uint64_t byte_len = clus_len * cluster_size;
        if (!out_runs.empty() && !out_runs.back().is_sparse &&
            out_runs.back().disk_offset + out_runs.back().length == disk_off) {
            out_runs.back().length += byte_len;
        } else {
            out_runs.push_back({disk_off, byte_len, false});
        }
    }
    return ok;
}

bool read_from_runs(const BlockDevice& dev,
                    const std::vector<DataRun>& runs,
                    uint64_t logical_offset,
                    void* out_buf,
                    size_t length) {
    auto* dst = static_cast<uint8_t*>(out_buf);
    uint64_t cur = 0;
    size_t done = 0;

    for (const auto& r : runs) {
        if (done >= length) break;
        uint64_t end = cur + r.length;
        uint64_t req = logical_offset + done;
        if (end > req) {
            uint64_t in_run = req - cur;
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(length - done, r.length - in_run));
            if (r.is_sparse) {
                std::memset(dst + done, 0, chunk);
                done += chunk;
            } else {
                size_t got = dev.read_at(r.disk_offset + in_run, dst + done, chunk);
                done += got;
                if (got < chunk) return false;
            }
        }
        cur = end;
    }
    return done == length;
}

void check_cluster_overwrites(const std::vector<uint8_t>& bitmap,
                              uint32_t cluster_size,
                              const std::vector<DataRun>& runs,
                              uint64_t& overwritten_out,
                              uint64_t& total_clusters_out) {
    overwritten_out = 0;
    total_clusters_out = 0;
    if (bitmap.empty() || cluster_size == 0) return;

    const size_t bmp_bytes = bitmap.size();
    for (const auto& r : runs) {
        if (r.is_sparse || r.length == 0) continue;
        uint64_t start_c = r.disk_offset / cluster_size;
        uint64_t cnt = (r.length + cluster_size - 1) / cluster_size;
        total_clusters_out += cnt;

        uint64_t c = start_c;
        uint64_t end_c = start_c + cnt;

        while (c < end_c && (c & 7ULL) != 0) {
            uint64_t idx = c >> 3;
            if (idx >= bmp_bytes) break;
            if (bitmap[idx] & (1u << (c & 7ULL))) ++overwritten_out;
            ++c;
        }
        while (c + 8 <= end_c) {
            uint64_t idx = c >> 3;
            if (idx >= bmp_bytes) break;
            uint8_t v = bitmap[idx];
            if (v != 0) overwritten_out += static_cast<uint64_t>(std::popcount(v));
            c += 8;
        }
        while (c < end_c) {
            uint64_t idx = c >> 3;
            if (idx >= bmp_bytes) break;
            if (bitmap[idx] & (1u << (c & 7ULL))) ++overwritten_out;
            ++c;
        }
    }
}

struct ParsedMftRecord {
    uint64_t record_num = 0;
    uint64_t parent_ref = 0;
    uint64_t base_ref = 0;
    std::string name;
    int name_priority = -1; // Prefer Win32(1) / Win32&DOS(3) / POSIX(0) over DOS-only(2)
    uint64_t size_bytes = 0;
    uint64_t mtime = 0;
    bool in_use = false;
    bool is_directory = false;
    bool has_data_attr = false;
    bool is_resident = false;
    bool runs_incomplete = false;
    std::vector<uint8_t> resident_data;
    std::vector<NtfsDataChunk> data_chunks;
};

bool parse_mft_record(uint8_t* rec, size_t rec_size, uint64_t rec_num,
                      const NtfsBootInfo& boot, ParsedMftRecord& out,
                      std::string* volume_label_out = nullptr) {
    if (rec_size < 48 || std::memcmp(rec, "FILE", 4) != 0) return false;
    if (!apply_usa_fixup(rec, rec_size)) return false;

    uint16_t attr_off = read_le16(rec + 0x14);
    uint16_t flags = read_le16(rec + 0x16);
    uint32_t used_size = read_le32(rec + 0x18);
    uint64_t base_ref = read_le64(rec + 0x20) & 0x0000FFFFFFFFFFFFULL;

    if (attr_off < 40 || attr_off >= rec_size) return false;
    size_t limit = std::min<size_t>(rec_size, std::max<size_t>(used_size, attr_off));

    out.record_num = rec_num;
    out.base_ref = base_ref;
    out.in_use = (flags & 0x01) != 0;
    out.is_directory = (flags & 0x02) != 0;

    size_t pos = attr_off;
    while (pos + 8 <= limit) {
        uint32_t atype = read_le32(rec + pos);
        if (atype == ATTR_END_MARKER) break;
        uint32_t alen = read_le32(rec + pos + 4);
        if (alen < 16 || pos + alen > limit) break;

        uint8_t non_res = rec[pos + 8];
        uint8_t name_len = rec[pos + 9];

        if (atype == ATTR_STANDARD_INFORMATION && non_res == 0 && pos + 24 <= limit) {
            uint16_t val_off = read_le16(rec + pos + 20);
            uint32_t val_len = read_le32(rec + pos + 16);
            if (pos + val_off + 24 <= limit && val_len >= 24) {
                uint64_t mod_ft = read_le64(rec + pos + val_off + 8);
                out.mtime = filetime_to_unix(mod_ft);
            }
        } else if (atype == ATTR_FILE_NAME && non_res == 0 && pos + 24 <= limit) {
            uint16_t val_off = read_le16(rec + pos + 20);
            uint32_t val_len = read_le32(rec + pos + 16);
            if (pos + val_off + 66 <= limit && val_len >= 66) {
                const uint8_t* fn = rec + pos + val_off;
                uint64_t parent = read_le64(fn) & 0x0000FFFFFFFFFFFFULL;
                uint64_t fn_mtime = filetime_to_unix(read_le64(fn + 16));
                uint64_t fn_real_sz = read_le64(fn + 48);
                uint8_t nlen = fn[64];
                uint8_t ns = fn[65];

                if (pos + val_off + 66 + static_cast<size_t>(nlen) * 2 <= limit && nlen > 0) {
                    int prio = (ns == 2) ? 0 : ((ns == 1 || ns == 3) ? 2 : 1);
                    if (prio > out.name_priority) {
                        out.name_priority = prio;
                        out.parent_ref = parent;
                        out.name = utf16le_to_utf8(fn + 66, nlen);
                        if (out.mtime == 0) out.mtime = fn_mtime;
                        if (out.size_bytes == 0 && fn_real_sz > 0) out.size_bytes = fn_real_sz;
                    }
                }
            }
        } else if (atype == ATTR_VOLUME_NAME && non_res == 0 && volume_label_out && pos + 24 <= limit) {
            uint16_t val_off = read_le16(rec + pos + 20);
            uint32_t val_len = read_le32(rec + pos + 16);
            if (pos + val_off + val_len <= limit && val_len >= 2) {
                *volume_label_out = utf16le_to_utf8(rec + pos + val_off, val_len / 2);
            }
        } else if (atype == ATTR_DATA && name_len == 0) {
            // Default unnamed $DATA stream
            out.has_data_attr = true;
            if (non_res == 0 && pos + 24 <= limit) {
                uint32_t val_len = read_le32(rec + pos + 16);
                uint16_t val_off = read_le16(rec + pos + 20);
                if (pos + val_off + val_len <= limit) {
                    out.is_resident = true;
                    out.size_bytes = val_len;
                    out.resident_data.assign(rec + pos + val_off, rec + pos + val_off + val_len);
                }
            } else if (non_res == 1 && pos + 64 <= limit) {
                uint64_t start_vcn = read_le64(rec + pos + 16);
                uint16_t run_off = read_le16(rec + pos + 32);
                uint64_t real_sz = read_le64(rec + pos + 48);
                if (start_vcn == 0) {
                    out.size_bytes = real_sz;
                }
                if (run_off < alen) {
                    NtfsDataChunk chunk;
                    chunk.start_vcn = start_vcn;
                    bool dec_ok = decode_ntfs_data_runs(rec + pos + run_off, alen - run_off,
                                                        boot.cluster_size, boot.total_clusters,
                                                        chunk.runs);
                    if (!dec_ok) out.runs_incomplete = true;
                    if (!chunk.runs.empty()) {
                        out.data_chunks.push_back(std::move(chunk));
                    }
                }
            }
        }

        pos += alen;
    }

    return true;
}

} // namespace

bool NtfsScanner::parse_boot_sector(const BlockDevice& dev, NtfsBootInfo& info_out) {
    info_out = NtfsBootInfo{};
    uint8_t vbr[512];
    if (dev.read_exact(0, vbr, sizeof(vbr)) && parse_vbr_bytes(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = false;
        return true;
    }
    // Fallback: NTFS stores a backup boot sector in the very last sector of the volume!
    if (dev.size() >= 512 &&
        dev.read_exact(dev.size() - 512, vbr, sizeof(vbr)) &&
        parse_vbr_bytes(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = true;
        return true;
    }
    if (dev.size() >= 4096 &&
        dev.read_exact(dev.size() - 4096, vbr, sizeof(vbr)) &&
        parse_vbr_bytes(vbr, dev.size(), info_out)) {
        info_out.used_backup_vbr = true;
        return true;
    }
    return false;
}

NtfsScanResult NtfsScanner::scan(const BlockDevice& dev,
                                 const ScanOptions& options,
                                 const ProgressCallback& progress_cb,
                                 const FileDiscoveredCallback& file_cb,
                                 const std::atomic<bool>& cancel_flag) {
    NtfsScanResult result;
    if (!parse_boot_sector(dev, result.boot)) {
        return result;
    }
    result.is_valid_ntfs = true;
    result.cluster_size = result.boot.cluster_size;
    const auto& boot = result.boot;

    // 1. Read MFT Record 0 ($MFT) to get the full (potentially fragmented) $MFT data runs!
    std::vector<uint8_t> rec0_buf(boot.mft_record_size);
    if (!dev.read_exact(boot.mft_lcn * boot.cluster_size, rec0_buf.data(), rec0_buf.size())) {
        return result;
    }
    ParsedMftRecord mft0;
    if (!parse_mft_record(rec0_buf.data(), rec0_buf.size(), 0, boot, mft0) || mft0.data_chunks.empty()) {
        return result;
    }

    std::vector<DataRun> mft_runs;
    for (const auto& ch : mft0.data_chunks) {
        mft_runs.insert(mft_runs.end(), ch.runs.begin(), ch.runs.end());
    }
    uint64_t mft_total_bytes = mft0.size_bytes;
    if (mft_total_bytes == 0) {
        for (const auto& r : mft_runs) mft_total_bytes += r.length;
    }
    uint64_t total_records = mft_total_bytes / boot.mft_record_size;
    if (total_records == 0 || total_records > 200000000ULL) return result;

    // 2. Load $Bitmap (MFT Record 6) for accurate overwrite detection & raw-carver skip map
    if (total_records > 6) {
        std::vector<uint8_t> rec6_buf(boot.mft_record_size);
        if (read_from_runs(dev, mft_runs, 6ULL * boot.mft_record_size, rec6_buf.data(), rec6_buf.size())) {
            ParsedMftRecord bmp_rec;
            if (parse_mft_record(rec6_buf.data(), rec6_buf.size(), 6, boot, bmp_rec)) {
                uint64_t bmp_bytes = bmp_rec.size_bytes;
                if (bmp_bytes > 0 && bmp_bytes <= 512ULL * 1024 * 1024) {
                    if (bmp_rec.is_resident) {
                        result.allocated_cluster_bitmap = bmp_rec.resident_data;
                    } else if (!bmp_rec.data_chunks.empty()) {
                        std::vector<DataRun> bmp_runs;
                        for (const auto& ch : bmp_rec.data_chunks) {
                            bmp_runs.insert(bmp_runs.end(), ch.runs.begin(), ch.runs.end());
                        }
                        result.allocated_cluster_bitmap.resize(static_cast<size_t>(bmp_bytes), 0);
                        read_from_runs(dev, bmp_runs, 0, result.allocated_cluster_bitmap.data(),
                                       result.allocated_cluster_bitmap.size());
                    }
                }
            }
        }
    }

    // 3. Stream-scan ALL MFT records in 1 MiB batches
    struct DirNodeLink {
        uint64_t parent_ref = 0;
        std::string name;
    };
    std::unordered_map<uint64_t, DirNodeLink> dir_links;
    std::unordered_map<uint64_t, ParsedMftRecord> base_records;
    std::unordered_map<uint64_t, std::vector<NtfsDataChunk>> ext_data_chunks;

    const uint64_t batch_recs = std::max<uint64_t>(1, (1024 * 1024) / boot.mft_record_size);
    std::vector<uint8_t> batch_buf(static_cast<size_t>(batch_recs * boot.mft_record_size));

    for (uint64_t rec_start = 0; rec_start < total_records; rec_start += batch_recs) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;

        uint64_t count = std::min<uint64_t>(batch_recs, total_records - rec_start);
        size_t bytes_to_read = static_cast<size_t>(count * boot.mft_record_size);

        if (progress_cb) {
            ScanProgress p;
            p.phase = "Scanning NTFS Master File Table ($MFT)...";
            p.fraction = 0.70 * (static_cast<double>(rec_start) / std::max<uint64_t>(1, total_records));
            p.bytes_scanned = rec_start * boot.mft_record_size;
            p.total_bytes = mft_total_bytes;
            p.files_found = base_records.size();
            progress_cb(p);
        }

        if (!read_from_runs(dev, mft_runs, rec_start * boot.mft_record_size, batch_buf.data(), bytes_to_read)) {
            continue;
        }

        for (uint64_t i = 0; i < count; ++i) {
            uint64_t rnum = rec_start + i;
            uint8_t* ptr = batch_buf.data() + static_cast<size_t>(i * boot.mft_record_size);
            if (std::memcmp(ptr, "FILE", 4) != 0) continue;

            ParsedMftRecord rec;
            std::string vol_lbl;
            if (!parse_mft_record(ptr, boot.mft_record_size, rnum, boot, rec,
                                  (rnum == 3) ? &vol_lbl : nullptr)) {
                continue;
            }
            if (rnum == 3 && !vol_lbl.empty()) {
                result.boot.volume_label = vol_lbl;
            }
            ++result.mft_records_scanned;

            // Extension MFT record belonging to a fragmented base file record
            if (rec.base_ref != 0) {
                for (auto& ch : rec.data_chunks) {
                    ext_data_chunks[rec.base_ref].push_back(std::move(ch));
                }
                continue;
            }

            if (rec.is_directory && !rec.name.empty()) {
                dir_links[rnum] = {rec.parent_ref, rec.name};
                continue;
            }

            // Skip NTFS system metafiles (records 0..15) unless live files requested
            if (rnum < 16) continue;
            if (options.live_files_only && !rec.in_use) continue;
            if (rec.in_use && !options.include_live_files && !options.live_files_only) continue;
            if (rec.name.empty() && !rec.has_data_attr) continue;

            base_records[rnum] = std::move(rec);
        }
    }

    // Merge extension record data chunks onto their base records
    for (auto& [base_num, chunks] : ext_data_chunks) {
        auto it = base_records.find(base_num);
        if (it == base_records.end()) continue;
        for (auto& ch : chunks) {
            it->second.data_chunks.push_back(std::move(ch));
        }
    }

    auto resolve_ntfs_path = [&](uint64_t parent_ref, const std::string& filename) -> std::string {
        std::vector<std::string> parts;
        parts.push_back(filename);
        std::unordered_set<uint64_t> visited;
        uint64_t cur = parent_ref;
        bool reached_root = false;

        for (int depth = 0; depth < 64; ++depth) {
            if (cur == 5) { // NTFS root directory is always MFT record 5
                reached_root = true;
                break;
            }
            if (cur == 0 || !visited.insert(cur).second) break;
            auto it = dir_links.find(cur);
            if (it == dir_links.end()) break;
            if (it->second.name != ".") {
                parts.push_back(it->second.name);
            }
            cur = it->second.parent_ref;
        }

        std::reverse(parts.begin(), parts.end());
        std::string full = reached_root ? "" : "/[Recovered Folders]";
        for (const auto& p : parts) full += "/" + p;
        return full;
    };

    // 4. Emit RecoveredFile records with exact runs, overwrite checks, and content classification
    uint64_t next_id = 1;
    std::vector<uint8_t> head_buf(4096);
    const size_t total_base = base_records.size();
    size_t processed_base = 0;

    for (auto& [rnum, rec] : base_records) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;
        ++processed_base;
        if (progress_cb && ((processed_base & 2047u) == 0 || processed_base == total_base)) {
            ScanProgress p;
            p.phase = "Processing NTFS file records...";
            p.fraction = 0.70 + 0.30 * (static_cast<double>(processed_base) / std::max<size_t>(1, total_base));
            p.bytes_scanned = mft_total_bytes;
            p.total_bytes = mft_total_bytes;
            p.files_found = result.files.size();
            progress_cb(p);
        }

        RecoveredFile rf;
        rf.id = next_id++;
        rf.inode = static_cast<uint32_t>(rnum);
        rf.size_bytes = rec.size_bytes;
        rf.mtime = rec.mtime;
        rf.is_deleted = !rec.in_use;
        rf.is_directory = false;
        rf.source = rec.in_use ? RecoverySource::NtfsLiveFile : RecoverySource::NtfsDeletedRecord;

        if (rec.is_resident) {
            rf.inline_data = std::move(rec.resident_data);
            rf.size_bytes = rf.inline_data.size();
            rf.mapped_bytes = rf.inline_data.size();
            rf.has_data = true;
        } else if (!rec.data_chunks.empty()) {
            std::sort(rec.data_chunks.begin(), rec.data_chunks.end(),
                      [](const NtfsDataChunk& a, const NtfsDataChunk& b) {
                          return a.start_vcn < b.start_vcn;
                      });
            uint64_t left = rf.size_bytes;
            bool use_cap = (rf.size_bytes > 0);
            for (const auto& ch : rec.data_chunks) {
                for (const auto& r : ch.runs) {
                    if (use_cap && left == 0) break;
                    uint64_t len = use_cap ? std::min<uint64_t>(r.length, left) : r.length;
                    if (!rf.runs.empty() && !rf.runs.back().is_sparse && !r.is_sparse &&
                        rf.runs.back().disk_offset + rf.runs.back().length == r.disk_offset) {
                        rf.runs.back().length += len;
                    } else {
                        rf.runs.push_back({r.disk_offset, len, r.is_sparse});
                    }
                    rf.mapped_bytes += len;
                    if (use_cap) left -= len;
                }
            }
            if (rf.size_bytes == 0 && rf.mapped_bytes > 0) rf.size_bytes = rf.mapped_bytes;
            rf.has_data = !rf.runs.empty();
            rf.incomplete_extents = rec.runs_incomplete || (rf.size_bytes > 0 && rf.mapped_bytes < rf.size_bytes);

            for (const auto& r : rf.runs) {
                if (!r.is_sparse) { rf.primary_offset = r.disk_offset; break; }
            }
            if (rf.is_deleted && !result.allocated_cluster_bitmap.empty()) {
                check_cluster_overwrites(result.allocated_cluster_bitmap, boot.cluster_size,
                                         rf.runs, rf.overwritten_blocks, rf.total_data_blocks);
                rf.possibly_overwritten = (rf.overwritten_blocks > 0);
            }
        }

        // Read leading bytes to classify deleted / extensionless files accurately.
        // Skip random 4 KB disk reads for existing live files (classifying in-RAM by filename is 100x+ faster).
        size_t head_len = 0;
        if (!rf.inline_data.empty()) {
            head_len = std::min(head_buf.size(), rf.inline_data.size());
            std::memcpy(head_buf.data(), rf.inline_data.data(), head_len);
        } else if (rf.is_deleted && !rf.runs.empty() && !rf.runs.front().is_sparse) {
            size_t need = static_cast<size_t>(std::min<uint64_t>(head_buf.size(), rf.runs.front().length));
            head_len = dev.read_at(rf.runs.front().disk_offset, head_buf.data(), need);
        }

        ContentClassification cls = (head_len > 0)
            ? classify_file_content(head_buf.data(), head_len, rec.name)
            : classify_by_filename_only(rec.name);
        rf.detected_type = cls.type_name;
        rf.suggested_ext = cls.extension;
        rf.category = cls.category;

        if (!rec.name.empty()) {
            rf.name = rec.name;
            rf.full_path = resolve_ntfs_path(rec.parent_ref, rec.name);
            if (rf.name.find('.') == std::string::npos && !rf.detected_type.empty() &&
                rf.detected_type.find("no ext") == std::string::npos) {
                rf.detected_type += " (no ext)";
            }
        } else {
            if (!rf.has_data) continue;
            rf.name = "mft_" + std::to_string(rnum) + cls.extension;
            rf.full_path = std::string("/[Orphaned MFT Records]/") +
                           file_category_name(rf.category) + "/" + rf.name;
        }

        if (file_cb) file_cb(rf);
        result.files.push_back(std::move(rf));
    }

    return result;
}

} // namespace oer
