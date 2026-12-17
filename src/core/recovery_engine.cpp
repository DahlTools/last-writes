// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/recovery_engine.hpp"
#include "core/endian_utils.hpp"
#include "core/exfat_scanner.hpp"
#include "core/ext4_scanner.hpp"
#include "core/fat32_scanner.hpp"
#include "core/ntfs_scanner.hpp"
#include "core/platform_utils.hpp"
#include "core/raw_carver.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

namespace fs = std::filesystem;

namespace oer {

ScanResult RecoveryEngine::scan(const std::shared_ptr<BlockDevice>& dev,
                                const ScanOptions& options,
                                const ProgressCallback& progress_cb,
                                const std::atomic<bool>& cancel_flag,
                                const FileDiscoveredCallback& file_cb) {
    ScanResult res;
    res.source_device = dev;
    if (!dev || !dev->is_open()) {
        res.root = build_recovery_tree({});
        return res;
    }

    res.source_path = dev->path();
    res.source_size_bytes = dev->size();
    res.partitions = detect_partitions(*dev);

    struct TargetSlice {
        std::shared_ptr<BlockDevice> slice;
        uint64_t offset_bytes = 0;
        uint64_t size_bytes = 0;
        std::string label;
        std::string prefix;
        std::string fs_type; // "ext4", "ntfs", "exfat", or ""
    };
    std::vector<TargetSlice> targets;

    std::vector<PartitionInfo> supported_parts;
    for (const auto& p : res.partitions) {
        if (p.is_supported_fs()) supported_parts.push_back(p);
    }

    if (supported_parts.size() == 1 && supported_parts[0].offset_bytes == 0 &&
        supported_parts[0].size_bytes == dev->size()) {
        targets.push_back({dev, 0, dev->size(), dev->path(), "", supported_parts[0].fs_type});
    } else if (!supported_parts.empty()) {
        for (const auto& p : supported_parts) {
            std::string lbl = dev->path() + " [part " + std::to_string(p.index) + "]";
            auto slice = std::make_shared<SliceBlockDevice>(dev, p.offset_bytes, p.size_bytes, lbl);
            std::string pref;
            if (supported_parts.size() > 1) {
                pref = "/Partition_" + std::to_string(p.index) + "_" + p.fs_type;
                if (!p.volume_label.empty()) pref += "_" + p.volume_label;
            }
            targets.push_back({slice, p.offset_bytes, p.size_bytes, lbl, pref, p.fs_type});
        }
    } else {
        // Also check for NTFS, exFAT, or FAT32 backup boot sectors if primary VBR at offset 0 was wiped!
        std::string fallback_fs;
        NtfsBootInfo nbi;
        ExFatBootInfo ebi;
        Fat32BootInfo fbi;
        if (NtfsScanner::parse_boot_sector(*dev, nbi)) {
            fallback_fs = "ntfs";
        } else if (ExFatScanner::parse_boot_sector(*dev, ebi)) {
            fallback_fs = "exfat";
        } else if (Fat32Scanner::parse_boot_sector(*dev, fbi)) {
            fallback_fs = "fat32";
        }
        targets.push_back({dev, 0, dev->size(), dev->path(), "", fallback_fs});
    }

    uint64_t next_file_id = 1;

    for (size_t ti = 0; ti < targets.size(); ++ti) {
        if (cancel_flag.load(std::memory_order_relaxed)) {
            res.cancelled = true;
            break;
        }

        auto& target = targets[ti];
        res.partition_devices.push_back(target.slice);
        res.partition_slices.push_back({target.offset_bytes, target.size_bytes, target.label});

        std::vector<uint8_t> alloc_bmp;
        uint32_t step_size = (target.fs_type == "ext4")
                             ? 4096
                             : std::max<uint32_t>(512, target.slice->sector_size());
        Ext4Superblock target_sb;
        std::unordered_set<uint64_t> known_offsets;
        size_t slice_files_start = res.files.size();

        auto forward_file = [&](const RecoveredFile& orig) {
            if (!file_cb) return;
            if (target.prefix.empty()) {
                file_cb(orig);
            } else {
                RecoveredFile copy = orig;
                copy.full_path = target.prefix + copy.full_path;
                file_cb(copy);
            }
        };

        auto meta_cb = [&](const ScanProgress& p) {
            if (!progress_cb) return;
            ScanProgress scaled = p;
            double phase_weight = options.scan_raw_carve ? 0.35 : 1.0;
            scaled.fraction = (static_cast<double>(ti) + p.fraction * phase_weight) / targets.size();
            progress_cb(scaled);
        };

        // Phase 1: Native Filesystem Metadata Recovery (ext4 / NTFS / exFAT)
        if (options.scan_ext4_metadata && target.fs_type == "ext4") {
            Ext4ScanResult ext4_res = Ext4Scanner::scan(*target.slice, options, meta_cb, forward_file, cancel_flag);
            if (ext4_res.is_valid_ext4) {
                if (!res.ext4_detected) {
                    res.ext4_detected = true;
                    res.primary_superblock = ext4_res.superblock;
                }
                if (res.detected_fs_type.empty()) {
                    res.detected_fs_type = "ext4";
                    res.detected_block_size = ext4_res.block_size;
                }
                target_sb = ext4_res.superblock;
                res.journal_transactions += ext4_res.journal_transactions;
                step_size = ext4_res.block_size;
                alloc_bmp = std::move(ext4_res.allocated_block_bitmap);

                for (auto& f : ext4_res.files) {
                    f.id = next_file_id++;
                    if (!target.prefix.empty()) f.full_path = target.prefix + f.full_path;
                    if (f.primary_offset > 0 && f.has_data) known_offsets.insert(f.primary_offset);
                    res.files.push_back(std::move(f));
                    res.file_device_index.push_back(ti);
                }
            }
        } else if (options.scan_ext4_metadata && target.fs_type == "ntfs") {
            NtfsScanResult ntfs_res = NtfsScanner::scan(*target.slice, options, meta_cb, forward_file, cancel_flag);
            if (ntfs_res.is_valid_ntfs) {
                if (res.detected_fs_type.empty()) {
                    res.detected_fs_type = "ntfs";
                    res.detected_block_size = ntfs_res.cluster_size;
                }
                step_size = ntfs_res.cluster_size;
                alloc_bmp = std::move(ntfs_res.allocated_cluster_bitmap);

                for (auto& f : ntfs_res.files) {
                    f.id = next_file_id++;
                    if (!target.prefix.empty()) f.full_path = target.prefix + f.full_path;
                    if (f.primary_offset > 0 && f.has_data) known_offsets.insert(f.primary_offset);
                    res.files.push_back(std::move(f));
                    res.file_device_index.push_back(ti);
                }
            }
        } else if (options.scan_ext4_metadata && target.fs_type == "exfat") {
            ExFatScanResult exfat_res = ExFatScanner::scan(*target.slice, options, meta_cb, forward_file, cancel_flag);
            if (exfat_res.is_valid_exfat) {
                if (res.detected_fs_type.empty()) {
                    res.detected_fs_type = "exfat";
                    res.detected_block_size = exfat_res.cluster_size;
                }
                // Keep 512-byte sector stepping for exFAT raw carve since ClusterHeapOffset
                // can be misaligned relative to cluster_size; skip already-recovered offsets.
                step_size = std::max<uint32_t>(512, target.slice->sector_size());

                for (auto& f : exfat_res.files) {
                    f.id = next_file_id++;
                    if (!target.prefix.empty()) f.full_path = target.prefix + f.full_path;
                    if (f.primary_offset > 0 && f.has_data) known_offsets.insert(f.primary_offset);
                    res.files.push_back(std::move(f));
                    res.file_device_index.push_back(ti);
                }
            }
        } else if (options.scan_ext4_metadata && target.fs_type == "fat32") {
            Fat32ScanResult fat_res = Fat32Scanner::scan(*target.slice, options, meta_cb, forward_file, cancel_flag);
            if (fat_res.is_valid_fat32) {
                if (res.detected_fs_type.empty()) {
                    res.detected_fs_type = "fat32";
                    res.detected_block_size = fat_res.cluster_size;
                }
                step_size = std::max<uint32_t>(512, target.slice->sector_size());

                for (auto& f : fat_res.files) {
                    f.id = next_file_id++;
                    if (!target.prefix.empty()) f.full_path = target.prefix + f.full_path;
                    if (f.primary_offset > 0 && f.has_data) known_offsets.insert(f.primary_offset);
                    res.files.push_back(std::move(f));
                    res.file_device_index.push_back(ti);
                }
            }
        }

        if (cancel_flag.load(std::memory_order_relaxed)) {
            res.cancelled = true;
            break;
        }

        // Phase 2: Raw File Recognition / Carving (64-bit, any file size up to TB!)
        if (options.scan_raw_carve) {
            auto carve_cb = [&](const ScanProgress& p) {
                if (!progress_cb) return;
                ScanProgress scaled = p;
                double base = (options.scan_ext4_metadata && !target.fs_type.empty()) ? 0.35 : 0.0;
                double weight = 1.0 - base;
                scaled.fraction = (static_cast<double>(ti) + base + p.fraction * weight) / targets.size();
                scaled.files_found = res.files.size() + p.files_found;
                progress_cb(scaled);
            };

            bool any_incomplete = false;
            for (size_t fi = slice_files_start; fi < res.files.size(); ++fi) {
                if (res.files[fi].incomplete_extents) { any_incomplete = true; break; }
            }
            std::vector<OrphanExtentBlock> orphan_extents;

            auto carved = RawCarver::scan(*target.slice, step_size, alloc_bmp, known_offsets,
                                          options, next_file_id, carve_cb, forward_file, cancel_flag,
                                          (target_sb.valid && any_incomplete) ? &orphan_extents : nullptr);

            if (target_sb.valid && any_incomplete && !orphan_extents.empty()) {
                Ext4Scanner::stitch_orphan_extent_blocks(*target.slice, target_sb, alloc_bmp,
                                                         orphan_extents, res.files);
            }

            for (auto& f : carved) {
                f.id = next_file_id++;
                if (!target.prefix.empty()) {
                    f.full_path = target.prefix + f.full_path;
                }
                res.files.push_back(std::move(f));
                res.file_device_index.push_back(ti);
            }
        }
    }

    if (cancel_flag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
    }
    res.live_files_loaded = options.include_live_files && !res.cancelled;

    res.root = build_recovery_tree(res.files);

    if (progress_cb) {
        ScanProgress done;
        done.phase = res.cancelled ? "Scan cancelled." : "Scan complete.";
        done.fraction = 1.0;
        done.bytes_scanned = dev->size();
        done.total_bytes = dev->size();
        done.files_found = res.files.size();
        progress_cb(done);
    }

    return res;
}

size_t RecoveryEngine::load_existing_files(ScanResult& scan_result,
                                           const ReadToleranceOptions& tolerance,
                                           const ProgressCallback& progress_cb,
                                           const std::atomic<bool>& cancel_flag,
                                           const FileDiscoveredCallback& file_cb) {
    auto dev = scan_result.source_device;
    if (!dev || !dev->is_open()) return 0;

    if (scan_result.partitions.empty()) {
        scan_result.partitions = detect_partitions(*dev);
    }

    struct TargetSlice {
        std::shared_ptr<BlockDevice> slice;
        uint64_t offset_bytes = 0;
        uint64_t size_bytes = 0;
        std::string label;
        std::string prefix;
        std::string fs_type;
    };
    std::vector<TargetSlice> targets;

    std::vector<PartitionInfo> supported_parts;
    for (const auto& p : scan_result.partitions) {
        if (p.is_supported_fs()) supported_parts.push_back(p);
    }

    if (supported_parts.size() == 1 && supported_parts[0].offset_bytes == 0 &&
        supported_parts[0].size_bytes == dev->size()) {
        targets.push_back({dev, 0, dev->size(), dev->path(), "", supported_parts[0].fs_type});
    } else if (!supported_parts.empty()) {
        for (const auto& p : supported_parts) {
            std::string lbl = dev->path() + " [part " + std::to_string(p.index) + "]";
            auto slice = std::make_shared<SliceBlockDevice>(dev, p.offset_bytes, p.size_bytes, lbl);
            std::string pref;
            if (supported_parts.size() > 1) {
                pref = "/Partition_" + std::to_string(p.index) + "_" + p.fs_type;
                if (!p.volume_label.empty()) pref += "_" + p.volume_label;
            }
            targets.push_back({slice, p.offset_bytes, p.size_bytes, lbl, pref, p.fs_type});
        }
    } else {
        std::string fallback_fs;
        NtfsBootInfo nbi;
        ExFatBootInfo ebi;
        Fat32BootInfo fbi;
        if (NtfsScanner::parse_boot_sector(*dev, nbi)) fallback_fs = "ntfs";
        else if (ExFatScanner::parse_boot_sector(*dev, ebi)) fallback_fs = "exfat";
        else if (Fat32Scanner::parse_boot_sector(*dev, fbi)) fallback_fs = "fat32";
        targets.push_back({dev, 0, dev->size(), dev->path(), "", fallback_fs});
    }

    uint64_t next_file_id = 1;
    std::unordered_set<std::string> seen_live;
    for (size_t i = 0; i < scan_result.files.size(); ++i) {
        const auto& f = scan_result.files[i];
        if (f.id >= next_file_id) next_file_id = f.id + 1;
        if (!f.is_deleted) {
            size_t di = (i < scan_result.file_device_index.size()) ? scan_result.file_device_index[i] : 0;
            seen_live.insert(std::to_string(di) + "|" + f.full_path + "|" + std::to_string(f.inode));
        }
    }

    ScanOptions live_opts;
    live_opts.scan_ext4_metadata = true;
    live_opts.scan_ext4_journal = false;        // Not needed for existing live files
    live_opts.scan_raw_carve = false;           // Completely skip slow raw carving!
    live_opts.detect_text_without_ext = false;  // Skip per-file 4 KB header sniff reads
    live_opts.include_live_files = true;
    live_opts.live_files_only = true;
    live_opts.read_tolerance = tolerance;

    size_t added = 0;
    std::unordered_set<std::string> streamed_live = seen_live;

    for (size_t ti = 0; ti < targets.size(); ++ti) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;
        auto& target = targets[ti];
        if (target.fs_type.empty()) continue;

        // Match or register partition_device index so recovery & inspector read from the right slice
        size_t dev_idx = scan_result.partition_slices.size();
        for (size_t si = 0; si < scan_result.partition_slices.size(); ++si) {
            if (scan_result.partition_slices[si].offset_bytes == target.offset_bytes &&
                scan_result.partition_slices[si].size_bytes == target.size_bytes) {
                dev_idx = si;
                break;
            }
        }
        if (dev_idx == scan_result.partition_slices.size()) {
            scan_result.partition_devices.push_back(target.slice);
            scan_result.partition_slices.push_back({target.offset_bytes, target.size_bytes, target.label});
        }

        size_t target_streamed = 0;
        auto forward_live_file = [&](const RecoveredFile& orig) {
            if (orig.is_deleted) return;
            std::string full_path = target.prefix.empty() ? orig.full_path : (target.prefix + orig.full_path);
            std::string key = std::to_string(dev_idx) + "|" + full_path + "|" + std::to_string(orig.inode);
            if (!streamed_live.insert(key).second) return;
            ++target_streamed;
            if (!file_cb) return;
            if (target.prefix.empty()) {
                file_cb(orig);
            } else {
                RecoveredFile copy = orig;
                copy.full_path = std::move(full_path);
                file_cb(copy);
            }
        };

        auto meta_cb = [&](const ScanProgress& p) {
            if (!progress_cb) return;
            ScanProgress scaled = p;
            scaled.phase = "Loading existing files (" + target.fs_type + ")...";
            scaled.fraction = (static_cast<double>(ti) + p.fraction) / std::max<size_t>(1, targets.size());
            scaled.files_found = added + (target_streamed > 0 ? target_streamed : p.files_found);
            progress_cb(scaled);
        };

        std::vector<RecoveredFile> found;
        if (target.fs_type == "ext4") {
            auto r = Ext4Scanner::scan(*target.slice, live_opts, meta_cb, forward_live_file, cancel_flag);
            if (r.is_valid_ext4) found = std::move(r.files);
        } else if (target.fs_type == "ntfs") {
            auto r = NtfsScanner::scan(*target.slice, live_opts, meta_cb, forward_live_file, cancel_flag);
            if (r.is_valid_ntfs) found = std::move(r.files);
        } else if (target.fs_type == "exfat") {
            auto r = ExFatScanner::scan(*target.slice, live_opts, meta_cb, forward_live_file, cancel_flag);
            if (r.is_valid_exfat) found = std::move(r.files);
        } else if (target.fs_type == "fat32") {
            auto r = Fat32Scanner::scan(*target.slice, live_opts, meta_cb, forward_live_file, cancel_flag);
            if (r.is_valid_fat32) found = std::move(r.files);
        }

        for (auto& f : found) {
            if (f.is_deleted) continue;
            if (!target.prefix.empty()) f.full_path = target.prefix + f.full_path;
            std::string key = std::to_string(dev_idx) + "|" + f.full_path + "|" + std::to_string(f.inode);
            if (!seen_live.insert(key).second) continue;

            f.id = next_file_id++;
            scan_result.files.push_back(std::move(f));
            scan_result.file_device_index.push_back(dev_idx);
            ++added;
        }
    }

    if (!cancel_flag.load(std::memory_order_relaxed)) {
        scan_result.live_files_loaded = true;
    }
    if (added > 0) {
        scan_result.root = build_recovery_tree(scan_result.files);
    }

    if (progress_cb) {
        ScanProgress done;
        done.phase = cancel_flag.load(std::memory_order_relaxed)
                     ? "Loading existing files cancelled."
                     : ("Loaded " + std::to_string(added) + " existing file(s).");
        done.fraction = 1.0;
        done.bytes_scanned = dev->size();
        done.total_bytes = dev->size();
        done.files_found = scan_result.files.size();
        progress_cb(done);
    }

    return added;
}

RecoverySummary RecoveryEngine::recover_files(const ScanResult& scan_result,
                                              const std::vector<const RecoveredFile*>& selected_files,
                                              const std::string& dest_directory,
                                              const RecoveryProgressCallback& progress_cb,
                                              const std::atomic<bool>& cancel_flag,
                                              const ReadToleranceOptions& tolerance) {
    RecoverySummary summary;
    if (selected_files.empty()) return summary;

    std::unordered_map<uint64_t, size_t> id_to_dev;
    id_to_dev.reserve(scan_result.files.size());
    for (size_t i = 0; i < scan_result.files.size() && i < scan_result.file_device_index.size(); ++i) {
        id_to_dev[scan_result.files[i].id] = scan_result.file_device_index[i];
    }

    uint64_t total_bytes = 0;
    for (const auto* f : selected_files) {
        if (f && f->has_data) total_bytes += f->size_bytes;
    }

    constexpr size_t kChunkSize = 4 * 1024 * 1024;
    std::vector<uint8_t> io_buf(kChunkSize);
    std::vector<uint8_t> zero_buf(kChunkSize, 0);

    uint64_t bytes_done = 0;
    uint64_t files_done = 0;
    fs::path base_dest = utf8_path(dest_directory);

    std::error_code ec;
    create_directories_for_user(base_dest, ec);
    if (ec) {
        summary.errors.push_back("Could not create destination directory '" + dest_directory + "': " + ec.message());
        summary.failed_files = selected_files.size();
        return summary;
    }

    for (const auto* f : selected_files) {
        if (cancel_flag.load(std::memory_order_relaxed)) {
            summary.cancelled = true;
            break;
        }
        if (!f) continue;

        if (!f->has_data) {
            ++summary.skipped_no_data;
            ++files_done;
            continue;
        }

        auto dit = id_to_dev.find(f->id);
        std::shared_ptr<BlockDevice> dev = scan_result.source_device;
        if (dit != id_to_dev.end() && dit->second < scan_result.partition_devices.size()) {
            dev = scan_result.partition_devices[dit->second];
        }
        if (!dev || !dev->is_open()) {
            ++summary.failed_files;
            summary.errors.push_back(f->full_path + ": source device is not open (re-open drive/image with permissions).");
            ++files_done;
            continue;
        }

        std::string rel = sanitize_relative_path(f->full_path);
        fs::path out_path = base_dest / utf8_path(rel);
        create_directories_for_user(out_path.parent_path(), ec);
        if (ec) {
            ++summary.failed_files;
            summary.errors.push_back(f->full_path + ": failed to create parent folder: " + ec.message());
            ++files_done;
            continue;
        }

        if (fs::exists(out_path, ec)) {
            std::string stem_u8 = path_to_utf8(out_path.stem());
            std::string ext_u8 = path_to_utf8(out_path.extension());
            fs::path parent = out_path.parent_path();
            for (int suffix = 1; suffix < 100000; ++suffix) {
                fs::path cand = parent / utf8_path(stem_u8 + "_" + std::to_string(suffix) + ext_u8);
                if (!fs::exists(cand, ec)) {
                    out_path = cand;
                    break;
                }
            }
        }

        std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            ++summary.failed_files;
            summary.errors.push_back(f->full_path + ": could not open output file '" + path_to_utf8(out_path) + "'.");
            ++files_done;
            continue;
        }

        bool write_ok = true;
        uint64_t written_for_file = 0;
        ReadErrorStats file_err_stats;

        if (!f->inline_data.empty()) {
            out.write(reinterpret_cast<const char*>(f->inline_data.data()),
                      static_cast<std::streamsize>(f->inline_data.size()));
            if (!out) write_ok = false;
            written_for_file = f->inline_data.size();
            bytes_done += written_for_file;
        } else {
            uint64_t remaining_file = f->size_bytes;
            for (const auto& run : f->runs) {
                if (cancel_flag.load(std::memory_order_relaxed)) {
                    summary.cancelled = true;
                    break;
                }
                if (remaining_file == 0) break;

                uint64_t run_left = std::min<uint64_t>(run.length, remaining_file);
                uint64_t run_pos = 0;

                while (run_left > 0) {
                    if (cancel_flag.load(std::memory_order_relaxed)) {
                        summary.cancelled = true;
                        break;
                    }
                    size_t chunk = static_cast<size_t>(std::min<uint64_t>(kChunkSize, run_left));
                    if (run.is_sparse) {
                        out.write(reinterpret_cast<const char*>(zero_buf.data()),
                                  static_cast<std::streamsize>(chunk));
                    } else {
                        size_t got = dev->read_tolerant(run.disk_offset + run_pos, io_buf.data(), chunk,
                                                        tolerance, &file_err_stats, &cancel_flag);
                        if (got < chunk) {
                            std::memset(io_buf.data() + got, 0, chunk - got);
                        }
                        out.write(reinterpret_cast<const char*>(io_buf.data()),
                                  static_cast<std::streamsize>(chunk));
                    }

                    if (!out) {
                        write_ok = false;
                        break;
                    }

                    run_pos += chunk;
                    run_left -= chunk;
                    remaining_file -= chunk;
                    written_for_file += chunk;
                    bytes_done += chunk;

                    if (progress_cb) {
                        RecoveryProgress rp;
                        rp.current_file = f->full_path;
                        rp.files_done = files_done;
                        rp.files_total = selected_files.size();
                        rp.bytes_done = bytes_done;
                        rp.bytes_total = total_bytes;
                        rp.bad_regions_skipped = summary.total_bad_regions + file_err_stats.bad_regions;
                        rp.unreadable_bytes = summary.total_unreadable_bytes + file_err_stats.unreadable_bytes;
                        rp.fraction = (total_bytes > 0)
                            ? static_cast<double>(bytes_done) / static_cast<double>(total_bytes)
                            : static_cast<double>(files_done) / std::max<size_t>(1, selected_files.size());
                        progress_cb(rp);
                    }
                }
                if (!write_ok || summary.cancelled) break;
            }
        }

        out.close();

        if (summary.cancelled) {
            fs::remove(out_path, ec);
            break;
        }
        if (write_ok) {
            restore_invoking_user_ownership(out_path);
            ++summary.recovered_files;
            summary.total_bytes_written += written_for_file;
            if (file_err_stats.bad_regions > 0) {
                ++summary.partial_damaged_files;
                summary.total_bad_regions += file_err_stats.bad_regions;
                summary.total_unreadable_bytes += file_err_stats.unreadable_bytes;
            }
        } else {
            ++summary.failed_files;
            summary.errors.push_back(f->full_path + ": I/O write error (check destination free space).");
        }

        ++files_done;
        if (progress_cb) {
            RecoveryProgress rp;
            rp.current_file = f->full_path;
            rp.files_done = files_done;
            rp.files_total = selected_files.size();
            rp.bytes_done = bytes_done;
            rp.bytes_total = total_bytes;
            rp.bad_regions_skipped = summary.total_bad_regions;
            rp.unreadable_bytes = summary.total_unreadable_bytes;
            rp.fraction = (total_bytes > 0)
                ? static_cast<double>(bytes_done) / static_cast<double>(total_bytes)
                : static_cast<double>(files_done) / std::max<size_t>(1, selected_files.size());
            progress_cb(rp);
        }
    }

    return summary;
}

size_t RecoveryEngine::read_file_slice(const ScanResult& scan_result,
                                       const RecoveredFile& file,
                                       uint64_t file_offset,
                                       void* buffer,
                                       size_t length) {
    if (!buffer || length == 0 || !file.has_data || file_offset >= file.size_bytes) return 0;
    size_t to_read = static_cast<size_t>(std::min<uint64_t>(length, file.size_bytes - file_offset));
    auto* dst = static_cast<uint8_t*>(buffer);

    if (!file.inline_data.empty()) {
        if (file_offset >= file.inline_data.size()) return 0;
        size_t n = std::min<size_t>(to_read, file.inline_data.size() - static_cast<size_t>(file_offset));
        std::memcpy(dst, file.inline_data.data() + file_offset, n);
        return n;
    }

    // Locate the underlying partition/slice device for this file
    std::shared_ptr<BlockDevice> dev = scan_result.source_device;
    for (size_t i = 0; i < scan_result.files.size() && i < scan_result.file_device_index.size(); ++i) {
        if (scan_result.files[i].id == file.id) {
            size_t di = scan_result.file_device_index[i];
            if (di < scan_result.partition_devices.size()) dev = scan_result.partition_devices[di];
            break;
        }
    }
    if (!dev || !dev->is_open()) return 0;

    uint64_t cur_logical = 0;
    size_t written = 0;
    for (const auto& run : file.runs) {
        if (written >= to_read) break;
        uint64_t run_end = cur_logical + run.length;
        uint64_t req_pos = file_offset + written;
        if (run_end > req_pos) {
            uint64_t in_run_off = req_pos - cur_logical;
            size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(to_read - written, run.length - in_run_off));
            if (run.is_sparse) {
                std::memset(dst + written, 0, chunk);
                written += chunk;
            } else {
                size_t got = dev->read_at(run.disk_offset + in_run_off, dst + written, chunk);
                if (got < chunk) {
                    std::memset(dst + written + got, 0, chunk - got);
                }
                written += chunk;
            }
        }
        cur_logical = run_end;
    }
    return written;
}

CloneSummary RecoveryEngine::clone_device_to_image(const std::shared_ptr<BlockDevice>& dev,
                                                   const std::string& dest_img_path,
                                                   const ReadToleranceOptions& tolerance,
                                                   const CloneProgressCallback& progress_cb,
                                                   const std::atomic<bool>& cancel_flag) {
    CloneSummary sum;
    if (!dev || !dev->is_open()) {
        sum.error_message = "Source device is not open.";
        return sum;
    }

    fs::path out_p = utf8_path(dest_img_path);
    std::error_code ec;
    if (out_p.has_parent_path()) {
        create_directories_for_user(out_p.parent_path(), ec);
    }

    std::ofstream out(out_p, std::ios::binary | std::ios::trunc);
    if (!out) {
        sum.error_message = "Could not create destination image file '" + dest_img_path + "'.";
        return sum;
    }

    constexpr size_t kChunk = 4 * 1024 * 1024;
    std::vector<uint8_t> buf(kChunk);
    const uint64_t total = dev->size();
    uint64_t pos = 0;
    uint64_t evicted_up_to = 0;
    ReadErrorStats err_stats;
    auto t0 = std::chrono::steady_clock::now();
    dev->advise_sequential();

    while (pos < total) {
        if (cancel_flag.load(std::memory_order_relaxed)) {
            sum.cancelled = true;
            break;
        }
        size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk, total - pos));
        size_t got = dev->read_tolerant(pos, buf.data(), want, tolerance, &err_stats, &cancel_flag);
        if (got == 0) {
            if (cancel_flag.load(std::memory_order_relaxed)) {
                sum.cancelled = true;
                break;
            }
            std::memset(buf.data(), 0, want);
            got = want;
        }
        out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(got));
        if (!out) {
            sum.error_message = "Write error while writing image (check destination free space).";
            out.close();
            return sum;
        }
        pos += got;
        if (pos - evicted_up_to >= 32ULL * 1024 * 1024) {
            dev->advise_dontneed(evicted_up_to, pos - evicted_up_to);
            evicted_up_to = pos;
        }
        sum.bytes_written = pos;
        sum.bad_regions_skipped = err_stats.bad_regions;
        sum.unreadable_bytes = err_stats.unreadable_bytes;

        if (progress_cb) {
            auto now = std::chrono::steady_clock::now();
            double secs = std::chrono::duration<double>(now - t0).count();
            CloneProgress cp;
            cp.bytes_cloned = pos;
            cp.total_bytes = total;
            cp.bad_regions_skipped = err_stats.bad_regions;
            cp.unreadable_bytes = err_stats.unreadable_bytes;
            cp.speed_mb_s = (secs > 0.01) ? (static_cast<double>(pos) / (1024.0 * 1024.0) / secs) : 0.0;
            cp.fraction = (total > 0) ? static_cast<double>(pos) / static_cast<double>(total) : 1.0;
            progress_cb(cp);
        }
    }

    out.close();
    restore_invoking_user_ownership(out_p);
    sum.success = !sum.cancelled;
    return sum;
}

bool RecoveryEngine::export_scan_report_csv(const ScanResult& scan_result,
                                            const std::string& csv_path,
                                            std::string& error_out) {
    error_out.clear();
    auto csv_escape = [](const std::string& s) {
        std::string out = "\"";
        for (char c : s) {
            if (c == '"') out += "\"\"";
            else out.push_back(c);
        }
        out.push_back('"');
        return out;
    };

    fs::path csv_p = utf8_path(csv_path);
    std::ofstream os(csv_p, std::ios::trunc);
    if (!os) {
        error_out = "Could not open '" + csv_path + "' for writing.";
        return false;
    }

    os << "FullPath,Name,SizeBytes,MappedBytes,InodeOrCluster,DetectedType,Category,Source,Status,OverwrittenBlocks,PrimaryOffsetHex,DeletedOrModified\n";
    for (const auto& f : scan_result.files) {
        std::string status = "Good";
        if (!f.has_data) status = "Metadata Only";
        else if (!f.is_deleted) status = "Existing";
        else if (f.incomplete_extents) status = "Incomplete";
        else if (f.overwritten_blocks > 0 || f.possibly_overwritten) status = "Overwritten";
        else if (f.size_estimated) status = "Carved (Est. Size)";

        char off_hex[32];
        std::snprintf(off_hex, sizeof(off_hex), "0x%llX", static_cast<unsigned long long>(f.primary_offset));
        uint64_t ts = f.dtime ? f.dtime : f.mtime;

        os << csv_escape(f.full_path) << ","
           << csv_escape(f.name) << ","
           << f.size_bytes << ","
           << f.mapped_bytes << ","
           << f.inode << ","
           << csv_escape(f.detected_type) << ","
           << csv_escape(file_category_name(f.category)) << ","
           << csv_escape(recovery_source_name(f.source)) << ","
           << csv_escape(status) << ","
           << f.overwritten_blocks << ","
           << off_hex << ","
           << csv_escape(format_unix_time(ts)) << "\n";
    }
    os.close();
    if (!os) {
        error_out = "I/O error writing CSV report.";
        return false;
    }
    restore_invoking_user_ownership(csv_p);
    return true;
}

} // namespace oer
