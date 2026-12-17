// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/scan_session.hpp"
#include "core/platform_utils.hpp"

#include <cstring>
#include <fstream>
#include <vector>

namespace oer {

namespace {

constexpr char kSessionMagic[8] = {'O', 'E', 'R', 'S', 'C', 'A', 'N', '1'};
constexpr uint32_t kSessionVersion = 1;

template <typename T>
bool write_pod(std::ostream& os, const T& val) {
    os.write(reinterpret_cast<const char*>(&val), sizeof(T));
    return static_cast<bool>(os);
}

template <typename T>
bool read_pod(std::istream& is, T& val) {
    is.read(reinterpret_cast<char*>(&val), sizeof(T));
    return static_cast<bool>(is);
}

bool write_str(std::ostream& os, const std::string& s) {
    uint32_t len = static_cast<uint32_t>(s.size());
    if (!write_pod(os, len)) return false;
    if (len > 0) os.write(s.data(), len);
    return static_cast<bool>(os);
}

bool read_str(std::istream& is, std::string& s, uint32_t max_len = 64 * 1024 * 1024) {
    uint32_t len = 0;
    if (!read_pod(is, len) || len > max_len) return false;
    s.resize(len);
    if (len > 0) is.read(s.data(), len);
    return static_cast<bool>(is);
}

} // namespace

bool save_scan_session(const ScanResult& scan_result,
                       const std::string& file_path,
                       std::string& error_out) {
    error_out.clear();
    std::filesystem::path sess_p = utf8_path(file_path);
    std::ofstream os(sess_p, std::ios::binary | std::ios::trunc);
    if (!os) {
        error_out = "Could not open '" + file_path + "' for writing.";
        return false;
    }

    os.write(kSessionMagic, sizeof(kSessionMagic));
    if (!write_pod(os, kSessionVersion)) {
        error_out = "Write error saving session header.";
        return false;
    }

    std::string src_path = scan_result.source_path;
    if (src_path.empty() && scan_result.source_device) {
        src_path = scan_result.source_device->path();
    }
    uint64_t src_size = scan_result.source_size_bytes;
    if (src_size == 0 && scan_result.source_device) {
        src_size = scan_result.source_device->size();
    }

    bool ok = write_str(os, src_path) &&
              write_pod(os, src_size) &&
              write_pod(os, scan_result.ext4_detected) &&
              write_pod(os, scan_result.primary_superblock.block_size) &&
              write_pod(os, scan_result.primary_superblock.blocks_count) &&
              write_pod(os, scan_result.primary_superblock.inodes_count) &&
              write_str(os, scan_result.primary_superblock.volume_name) &&
              write_pod(os, scan_result.journal_transactions) &&
              write_pod(os, scan_result.cancelled);

    // Save partition slice geometry (offset & size for each partition_device)
    uint32_t slice_cnt = static_cast<uint32_t>(scan_result.partition_slices.size());
    ok = ok && write_pod(os, slice_cnt);
    for (const auto& sl : scan_result.partition_slices) {
        ok = ok && write_pod(os, sl.offset_bytes) &&
                   write_pod(os, sl.size_bytes) &&
                   write_str(os, sl.label);
    }

    // Save all RecoveredFile entries
    uint64_t file_cnt = scan_result.files.size();
    ok = ok && write_pod(os, file_cnt);

    for (size_t i = 0; i < scan_result.files.size() && ok; ++i) {
        const auto& f = scan_result.files[i];
        uint32_t dev_idx = (i < scan_result.file_device_index.size())
                           ? static_cast<uint32_t>(scan_result.file_device_index[i])
                           : 0;
        uint8_t cat = static_cast<uint8_t>(f.category);
        uint8_t src = static_cast<uint8_t>(f.source);
        uint8_t flags = (f.is_deleted ? 1u : 0u) |
                        (f.is_directory ? 2u : 0u) |
                        (f.has_data ? 4u : 0u) |
                        (f.possibly_overwritten ? 8u : 0u) |
                        (f.incomplete_extents ? 16u : 0u) |
                        (f.size_estimated ? 32u : 0u);

        ok = write_pod(os, dev_idx) &&
             write_pod(os, f.id) &&
             write_pod(os, f.inode) &&
             write_str(os, f.name) &&
             write_str(os, f.full_path) &&
             write_pod(os, f.size_bytes) &&
             write_pod(os, f.mapped_bytes) &&
             write_pod(os, f.mtime) &&
             write_pod(os, f.dtime) &&
             write_pod(os, f.primary_offset) &&
             write_pod(os, f.overwritten_blocks) &&
             write_pod(os, f.total_data_blocks) &&
             write_str(os, f.detected_type) &&
             write_str(os, f.suggested_ext) &&
             write_pod(os, cat) &&
             write_pod(os, src) &&
             write_pod(os, flags);

        uint32_t run_cnt = static_cast<uint32_t>(f.runs.size());
        ok = ok && write_pod(os, run_cnt);
        for (const auto& r : f.runs) {
            uint8_t sp = r.is_sparse ? 1u : 0u;
            ok = ok && write_pod(os, r.disk_offset) &&
                       write_pod(os, r.length) &&
                       write_pod(os, sp);
        }

        uint32_t inl_cnt = static_cast<uint32_t>(f.inline_data.size());
        ok = ok && write_pod(os, inl_cnt);
        if (ok && inl_cnt > 0) {
            os.write(reinterpret_cast<const char*>(f.inline_data.data()), inl_cnt);
            ok = static_cast<bool>(os);
        }
    }

    os.close();
    if (!ok) {
        error_out = "I/O error while saving scan session to '" + file_path + "'.";
        return false;
    }
    restore_invoking_user_ownership(sess_p);
    return true;
}

std::shared_ptr<ScanResult> load_scan_session(const std::string& file_path,
                                              std::string& error_out,
                                              std::string& device_open_warning_out,
                                              const std::string& override_device_path) {
    error_out.clear();
    device_open_warning_out.clear();

    std::ifstream is(utf8_path(file_path), std::ios::binary);
    if (!is) {
        error_out = "Could not open scan session file '" + file_path + "'.";
        return nullptr;
    }

    char magic[8]{};
    is.read(magic, sizeof(magic));
    if (!is || std::memcmp(magic, kSessionMagic, sizeof(kSessionMagic)) != 0) {
        error_out = "Invalid scan session file (unrecognized header).";
        return nullptr;
    }

    uint32_t ver = 0;
    if (!read_pod(is, ver) || ver != kSessionVersion) {
        error_out = "Unsupported scan session version (" + std::to_string(ver) + ").";
        return nullptr;
    }

    auto res = std::make_shared<ScanResult>();
    bool ok = read_str(is, res->source_path) &&
              read_pod(is, res->source_size_bytes) &&
              read_pod(is, res->ext4_detected) &&
              read_pod(is, res->primary_superblock.block_size) &&
              read_pod(is, res->primary_superblock.blocks_count) &&
              read_pod(is, res->primary_superblock.inodes_count) &&
              read_str(is, res->primary_superblock.volume_name) &&
              read_pod(is, res->journal_transactions) &&
              read_pod(is, res->cancelled);
    res->primary_superblock.valid = res->ext4_detected;

    uint32_t slice_cnt = 0;
    ok = ok && read_pod(is, slice_cnt) && slice_cnt <= 1024;
    if (ok) {
        res->partition_slices.resize(slice_cnt);
        for (uint32_t i = 0; i < slice_cnt && ok; ++i) {
            ok = read_pod(is, res->partition_slices[i].offset_bytes) &&
                 read_pod(is, res->partition_slices[i].size_bytes) &&
                 read_str(is, res->partition_slices[i].label);
        }
    }

    uint64_t file_cnt = 0;
    ok = ok && read_pod(is, file_cnt) && file_cnt <= 50000000ULL;
    if (ok) {
        res->files.reserve(static_cast<size_t>(file_cnt));
        res->file_device_index.reserve(static_cast<size_t>(file_cnt));
    }

    for (uint64_t i = 0; i < file_cnt && ok; ++i) {
        uint32_t dev_idx = 0;
        RecoveredFile f;
        uint8_t cat = 0, src = 0, flags = 0;

        ok = read_pod(is, dev_idx) &&
             read_pod(is, f.id) &&
             read_pod(is, f.inode) &&
             read_str(is, f.name) &&
             read_str(is, f.full_path) &&
             read_pod(is, f.size_bytes) &&
             read_pod(is, f.mapped_bytes) &&
             read_pod(is, f.mtime) &&
             read_pod(is, f.dtime) &&
             read_pod(is, f.primary_offset) &&
             read_pod(is, f.overwritten_blocks) &&
             read_pod(is, f.total_data_blocks) &&
             read_str(is, f.detected_type) &&
             read_str(is, f.suggested_ext) &&
             read_pod(is, cat) &&
             read_pod(is, src) &&
             read_pod(is, flags);

        f.category = static_cast<FileCategory>(cat);
        f.source = static_cast<RecoverySource>(src);
        f.is_deleted = (flags & 1u) != 0;
        f.is_directory = (flags & 2u) != 0;
        f.has_data = (flags & 4u) != 0;
        f.possibly_overwritten = (flags & 8u) != 0;
        f.incomplete_extents = (flags & 16u) != 0;
        f.size_estimated = (flags & 32u) != 0;

        uint32_t run_cnt = 0;
        ok = ok && read_pod(is, run_cnt) && run_cnt <= 20000000U;
        if (ok) {
            f.runs.resize(run_cnt);
            for (uint32_t r = 0; r < run_cnt && ok; ++r) {
                uint8_t sp = 0;
                ok = read_pod(is, f.runs[r].disk_offset) &&
                     read_pod(is, f.runs[r].length) &&
                     read_pod(is, sp);
                f.runs[r].is_sparse = (sp != 0);
            }
        }

        uint32_t inl_cnt = 0;
        ok = ok && read_pod(is, inl_cnt) && inl_cnt <= 4096;
        if (ok && inl_cnt > 0) {
            f.inline_data.resize(inl_cnt);
            is.read(reinterpret_cast<char*>(f.inline_data.data()), inl_cnt);
            ok = static_cast<bool>(is);
        }

        if (ok) {
            res->files.push_back(std::move(f));
            res->file_device_index.push_back(dev_idx);
        }
    }

    if (!ok) {
        error_out = "Corrupted or truncated scan session file '" + file_path + "'.";
        return nullptr;
    }

    // Attempt to re-open the source device/image so recovery works immediately!
    std::string target_dev = override_device_path.empty() ? res->source_path : override_device_path;
    if (!target_dev.empty()) {
        std::string dev_err;
        auto dev = BlockDevice::open(target_dev, dev_err);
        if (dev) {
            res->source_device = dev;
            if (res->partition_slices.empty()) {
                res->partition_devices.push_back(dev);
            } else {
                for (const auto& sl : res->partition_slices) {
                    if (sl.offset_bytes == 0 && sl.size_bytes == dev->size()) {
                        res->partition_devices.push_back(dev);
                    } else {
                        res->partition_devices.push_back(
                            std::make_shared<SliceBlockDevice>(dev, sl.offset_bytes, sl.size_bytes, sl.label));
                    }
                }
            }
        } else {
            device_open_warning_out = "Loaded " + std::to_string(res->files.size()) +
                                      " saved results, but could not re-open source device '" +
                                      target_dev + "': " + dev_err +
                                      "\n\nYou can still browse results. To recover files, re-launch with "
                                      "disk access permissions or reconnect the drive.";
        }
    }

    res->root = build_recovery_tree(res->files);
    for (const auto& f : res->files) {
        if (!f.is_deleted) {
            res->live_files_loaded = true;
            break;
        }
    }
    return res;
}

} // namespace oer
