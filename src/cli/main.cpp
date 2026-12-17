// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/block_device.hpp"
#include "core/endian_utils.hpp"
#include "core/ext4_scanner.hpp"
#include "core/platform_utils.hpp"
#include "core/recovery_engine.hpp"
#include "core/scan_session.hpp"

#include <atomic>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

void print_tree(const oer::TreeNode& node, int depth) {
    for (int i = 0; i < depth; ++i) std::cout << "  ";
    if (node.is_directory) {
        std::cout << "[DIR] " << node.name << " (" << node.file_count
                  << " files, " << oer::format_bytes(node.total_size) << ")\n";
        for (const auto& ch : node.children) {
            print_tree(*ch, depth + 1);
        }
    } else if (node.file) {
        const auto& f = *node.file;
        std::cout << "- " << f.name << "  [" << oer::format_bytes(f.size_bytes)
                  << " | " << f.detected_type
                  << " | " << oer::recovery_source_name(f.source);
        if (f.incomplete_extents) {
            std::cout << " | INCOMPLETE " << oer::format_bytes(f.mapped_bytes);
        } else if (f.overwritten_blocks > 0) {
            std::cout << " | OVERWRITTEN " << f.overwritten_blocks << " blks";
        }
        std::cout << "]\n";
    }
}

void print_usage(const char* argv0) {
    std::cout << "Last Writes CLI v1.4.0 (GPLv3+)\n"
              << "Usage:\n"
              << "  " << argv0 << " --list-devices\n"
              << "  " << argv0 << " <device_or_image> --inspect-inode <inode_num>\n"
              << "  " << argv0 << " <device_or_image> --clone <dest.img> [--skip-size <bytes>]\n"
              << "  " << argv0 << " <device_or_image> [--save-scan <file.lwscan>] [--export-csv <file.csv>] [--recover <dest_dir>] [--allow-same-drive] [--skip-size <bytes>] [--include-live] [--no-raw]\n"
              << "  " << argv0 << " --load-scan <file.lwscan> [--recover <dest_dir>] [--allow-same-drive] [--export-csv <file.csv>]\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string first = argv[1];
    if (first == "--help" || first == "-h") {
        print_usage(argv[0]);
        return 0;
    }
    if (first == "--list-devices") {
        auto devs = oer::enumerate_block_devices();
        for (const auto& d : devs) {
            std::cout << d.display_label() << "\n";
        }
        return 0;
    }

    oer::ScanOptions opts;
    std::string dest_dir;
    std::string save_scan_path;
    std::string load_scan_path;
    std::string export_csv_path;
    std::string clone_dest_path;
    std::string source_path;
    uint32_t inspect_inode = 0;
    bool allow_same_drive = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--include-live") opts.include_live_files = true;
        else if (arg == "--no-raw") opts.scan_raw_carve = false;
        else if (arg == "--no-journal") opts.scan_ext4_journal = false;
        else if (arg == "--allow-same-drive") allow_same_drive = true;
        else if (arg == "--recover" && i + 1 < argc) dest_dir = argv[++i];
        else if (arg == "--save-scan" && i + 1 < argc) save_scan_path = argv[++i];
        else if (arg == "--load-scan" && i + 1 < argc) load_scan_path = argv[++i];
        else if (arg == "--export-csv" && i + 1 < argc) export_csv_path = argv[++i];
        else if (arg == "--clone" && i + 1 < argc) clone_dest_path = argv[++i];
        else if (arg == "--skip-size" && i + 1 < argc) {
            opts.read_tolerance.skip_size_bytes = static_cast<uint32_t>(std::stoul(argv[++i]));
        }
        else if (arg == "--inspect-inode" && i + 1 < argc) {
            inspect_inode = static_cast<uint32_t>(std::stoul(argv[++i]));
        }
        else if (source_path.empty() && arg[0] != '-') source_path = arg;
    }

    if (!clone_dest_path.empty() && !source_path.empty()) {
        std::string parent_dir = oer::path_to_utf8(oer::utf8_path(clone_dest_path).parent_path());
        if (!parent_dir.empty() && oer::is_same_underlying_device(source_path, parent_dir)) {
            std::cerr << "Refusing to clone '" << source_path
                      << "' onto the same underlying storage device! Choose a destination on another drive.\n";
            return 2;
        }
        std::string err;
        auto dev = oer::BlockDevice::open(source_path, err);
        if (!dev) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::atomic<bool> cancel{false};
        auto csum = oer::RecoveryEngine::clone_device_to_image(
            dev, clone_dest_path, opts.read_tolerance, nullptr, cancel);
        if (!csum.success) {
            std::cerr << "Clone failed: " << csum.error_message << "\n";
            return 1;
        }
        std::cout << "Cloned " << oer::format_bytes(csum.bytes_written)
                  << " to " << clone_dest_path
                  << " (bad regions skipped: " << csum.bad_regions_skipped << ")\n";
        return 0;
    }

    if (inspect_inode > 0 && !source_path.empty()) {
        std::string err;
        auto dev = oer::BlockDevice::open(source_path, err);
        if (!dev) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::cout << oer::Ext4Scanner::inspect_inode_diagnostics(*dev, inspect_inode);
        return 0;
    }

    std::atomic<bool> cancel{false};
    std::shared_ptr<oer::ScanResult> res;

    if (!load_scan_path.empty()) {
        std::string err, warn;
        res = oer::load_scan_session(load_scan_path, err, warn, source_path);
        if (!res) {
            std::cerr << "Error loading scan session: " << err << "\n";
            return 1;
        }
        if (!warn.empty()) {
            std::cerr << "Warning: " << warn << "\n";
        }
        std::cout << "Loaded scan session: " << load_scan_path << " (source: " << res->source_path << ")\n";
    } else {
        if (source_path.empty()) {
            print_usage(argv[0]);
            return 1;
        }
        std::string err;
        auto dev = oer::BlockDevice::open(source_path, err);
        if (!dev) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        res = std::make_shared<oer::ScanResult>(oer::RecoveryEngine::scan(dev, opts, nullptr, cancel));
        std::cout << "Source: " << source_path << " (" << oer::format_bytes(dev->size()) << ")\n";
    }

    std::cout << "Filesystem: " << (res->detected_fs_type.empty() ? "raw" : res->detected_fs_type)
              << " | Journal txns: " << res->journal_transactions
              << " | Items found: " << res->files.size() << "\n\n";

    if (res->root) {
        print_tree(*res->root, 0);
    }

    if (!save_scan_path.empty()) {
        std::string err;
        if (!oer::save_scan_session(*res, save_scan_path, err)) {
            std::cerr << "Error saving scan session: " << err << "\n";
            return 1;
        }
        std::cout << "\nSaved scan session to: " << save_scan_path << "\n";
    }

    if (!export_csv_path.empty()) {
        std::string err;
        if (!oer::RecoveryEngine::export_scan_report_csv(*res, export_csv_path, err)) {
            std::cerr << "Error exporting CSV report: " << err << "\n";
            return 1;
        }
        std::cout << "Exported CSV report to: " << export_csv_path << "\n";
    }

    if (!dest_dir.empty()) {
        if (oer::is_same_underlying_device(res->source_path, dest_dir)) {
            if (!allow_same_drive) {
                std::cerr << "Refusing to recover onto the same source device ('" << res->source_path
                          << "') because writing there can overwrite deleted data!\n"
                          << "Choose a destination on another storage medium, or pass --allow-same-drive to force at your own risk.\n";
                return 2;
            }
            std::cerr << "WARNING: --allow-same-drive specified; recovering onto the same source device at your own risk!\n";
        }
        std::vector<const oer::RecoveredFile*> to_recover;
        for (const auto& f : res->files) {
            if (f.has_data) to_recover.push_back(&f);
        }
        auto sum = oer::RecoveryEngine::recover_files(*res, to_recover, dest_dir, nullptr, cancel, opts.read_tolerance);
        std::cout << "\nRecovered " << sum.recovered_files << " files ("
                  << oer::format_bytes(sum.total_bytes_written) << ") to " << dest_dir;
        if (sum.partial_damaged_files > 0) {
            std::cout << " [" << sum.partial_damaged_files << " partial, "
                      << sum.total_bad_regions << " bad regions skipped]";
        }
        std::cout << "\n";
        if (sum.failed_files > 0) {
            std::cerr << "Failed: " << sum.failed_files << "\n";
            return 1;
        }
    }

    return 0;
}
