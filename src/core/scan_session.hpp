// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/recovery_engine.hpp"

#include <memory>
#include <string>

namespace oer {

// Save a completed (or cancelled/partial) ScanResult to a compact binary session file (.oerscan)
// so large multi-terabyte scans never need to be re-run.
bool save_scan_session(const ScanResult& scan_result,
                       const std::string& file_path,
                       std::string& error_out);

// Load a previously saved ScanResult from a .oerscan session file.
// Attempts to re-open the original source device/image (or `override_device_path` if provided).
// Even if the source device cannot be opened immediately (e.g. drive unplugged or non-root),
// the full file tree still loads for browsing, and `device_open_warning_out` is populated.
std::shared_ptr<ScanResult> load_scan_session(const std::string& file_path,
                                              std::string& error_out,
                                              std::string& device_open_warning_out,
                                              const std::string& override_device_path = "");

} // namespace oer
