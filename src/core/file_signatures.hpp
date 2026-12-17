// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include "core/recovery_types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace oer {

struct ContentClassification {
    std::string type_name = "Binary Data";
    std::string extension; // e.g. ".png" or "" for extensionless
    FileCategory category = FileCategory::Other;
    bool confident = false;
    bool is_text = false;
};

// Inspect leading file bytes (magic numbers + structural heuristics + text/script detection).
// Works even when the file has no extension or no filename at all.
ContentClassification classify_file_content(const uint8_t* data,
                                            size_t len,
                                            const std::string& filename_hint = "");

// Fallback classification using only filename extension when file data is unavailable.
ContentClassification classify_by_filename_only(const std::string& filename);

// Check whether a buffer looks like genuine human-readable UTF-8/ASCII text (not random binary).
bool is_plausible_text_block(const uint8_t* data, size_t len, size_t* valid_text_len_out = nullptr);

} // namespace oer
