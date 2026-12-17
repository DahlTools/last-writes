// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/block_device.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace oer {

struct DataRun {
    uint64_t disk_offset = 0; // Byte offset relative to the partition/slice BlockDevice
    uint64_t length = 0;      // Byte length of this run
    bool is_sparse = false;   // If true, emit zero bytes without reading disk
};

enum class RecoverySource {
    Ext4DeletedInode,
    Ext4JournalRestored,
    Ext4DirSlack,
    Ext4OrphanInode,
    Ext4LiveFile,
    RawCarved,
    NtfsDeletedRecord,
    NtfsLiveFile,
    ExFatDeletedEntry,
    ExFatLiveFile,
    Fat32DeletedEntry,
    Fat32LiveFile
};

inline const char* recovery_source_name(RecoverySource s) {
    switch (s) {
        case RecoverySource::Ext4DeletedInode:    return "Ext4 Deleted Inode";
        case RecoverySource::Ext4JournalRestored: return "Ext4 Journal";
        case RecoverySource::Ext4DirSlack:        return "Ext4 Dir Entry";
        case RecoverySource::Ext4OrphanInode:     return "Ext4 Orphan Inode";
        case RecoverySource::Ext4LiveFile:        return "Ext4 Existing";
        case RecoverySource::RawCarved:           return "Raw Carved";
        case RecoverySource::NtfsDeletedRecord:   return "NTFS Deleted MFT";
        case RecoverySource::NtfsLiveFile:        return "NTFS Existing";
        case RecoverySource::ExFatDeletedEntry:   return "exFAT Deleted";
        case RecoverySource::ExFatLiveFile:       return "exFAT Existing";
        case RecoverySource::Fat32DeletedEntry:   return "FAT32 Deleted";
        case RecoverySource::Fat32LiveFile:       return "FAT32 Existing";
    }
    return "Unknown";
}

enum class FileCategory {
    Documents,
    Images,
    Videos,
    Audio,
    Archives,
    Databases,
    Executables,
    DiskImages,
    ScriptsAndText,
    Other
};

inline const char* file_category_name(FileCategory c) {
    switch (c) {
        case FileCategory::Documents:      return "Documents";
        case FileCategory::Images:         return "Images";
        case FileCategory::Videos:         return "Videos";
        case FileCategory::Audio:          return "Audio";
        case FileCategory::Archives:       return "Archives";
        case FileCategory::Databases:      return "Databases";
        case FileCategory::Executables:    return "Executables & Binaries";
        case FileCategory::DiskImages:     return "Disk Images";
        case FileCategory::ScriptsAndText: return "Scripts & Text";
        case FileCategory::Other:          return "Other";
    }
    return "Other";
}

struct RecoveredFile {
    uint64_t id = 0;
    uint32_t inode = 0;
    std::string name;
    std::string full_path;       // Always starts with '/'
    uint64_t size_bytes = 0;
    uint64_t mapped_bytes = 0;   // Bytes actually covered by intact extents/runs
    uint64_t mtime = 0;
    uint64_t dtime = 0;
    uint64_t primary_offset = 0; // First physical byte offset on device (0 if unknown/inline)
    uint64_t overwritten_blocks = 0;
    uint64_t total_data_blocks = 0;
    std::string detected_type;   // Human-readable detected content type
    std::string suggested_ext;   // e.g. ".png" or "" if extensionless
    FileCategory category = FileCategory::Other;
    RecoverySource source = RecoverySource::RawCarved;
    bool is_deleted = true;
    bool is_directory = false;
    bool has_data = false;
    bool possibly_overwritten = false;
    bool incomplete_extents = false; // True if some extent leaf blocks were missing/truncated
    bool size_estimated = false;     // True if raw carve could not find exact container footer
    std::vector<DataRun> runs;
    std::vector<uint8_t> inline_data;
};

struct ScanOptions {
    bool scan_ext4_metadata = true;
    bool scan_ext4_journal = true;
    bool scan_raw_carve = true;
    bool include_live_files = false;         // By default focus on deleted/lost files
    bool live_files_only = false;            // Metadata-only pass for existing (non-deleted) files only
    bool raw_carve_allocated_blocks = false; // If false, raw carver skips live allocated blocks
    bool detect_text_without_ext = true;     // Heuristic detection for extensionless text/scripts
    ReadToleranceOptions read_tolerance;     // Bad-sector skip & retry behavior
};

struct ScanProgress {
    std::string phase;          // e.g. "Analyzing ext4 journal", "Raw carving unallocated space"
    double fraction = 0.0;      // 0.0 .. 1.0
    uint64_t bytes_scanned = 0;
    uint64_t total_bytes = 0;
    uint64_t files_found = 0;
    uint64_t bad_regions_skipped = 0;
    uint64_t unreadable_bytes = 0;
};

using ProgressCallback = std::function<void(const ScanProgress&)>;
using FileDiscoveredCallback = std::function<void(const RecoveredFile&)>;

} // namespace oer
