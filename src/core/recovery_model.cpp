// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/recovery_model.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <unordered_map>

namespace oer {

namespace {

std::vector<std::string> split_path(const std::string& path) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : path) {
        if (c == '/' || c == '\\') {
            if (!cur.empty()) {
                parts.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

bool is_special_group(const std::string& name) {
    return !name.empty() && name.front() == '[' && name.back() == ']';
}

void sort_and_aggregate(TreeNode& node) {
    if (!node.is_directory) {
        node.total_size = node.file ? node.file->size_bytes : 0;
        node.file_count = 1;
        return;
    }

    node.total_size = 0;
    node.file_count = 0;
    for (auto& ch : node.children) {
        sort_and_aggregate(*ch);
        node.total_size += ch->total_size;
        node.file_count += ch->file_count;
    }

    std::sort(node.children.begin(), node.children.end(),
              [](const std::shared_ptr<TreeNode>& a, const std::shared_ptr<TreeNode>& b) {
                  // Directories before files
                  if (a->is_directory != b->is_directory) return a->is_directory > b->is_directory;
                  // Regular reconstructed directories before special [Orphaned]/[Raw Carved] buckets
                  bool sa = is_special_group(a->name);
                  bool sb = is_special_group(b->name);
                  if (sa != sb) return sa < sb;
                  // Case-insensitive alphabetical order
                  return std::lexicographical_compare(
                      a->name.begin(), a->name.end(),
                      b->name.begin(), b->name.end(),
                      [](char ca, char cb) {
                          return std::tolower(static_cast<unsigned char>(ca)) <
                                 std::tolower(static_cast<unsigned char>(cb));
                      });
              });
}

} // namespace

std::shared_ptr<TreeNode> build_recovery_tree(const std::vector<RecoveredFile>& files) {
    auto root = std::make_shared<TreeNode>();
    root->name = "/";
    root->full_path = "/";
    root->is_directory = true;

    // Map full_path -> directory TreeNode for O(1) lookup
    std::unordered_map<std::string, std::shared_ptr<TreeNode>> dir_map;
    dir_map["/"] = root;

    for (const auto& f : files) {
        auto parts = split_path(f.full_path);
        if (parts.empty()) continue;

        std::shared_ptr<TreeNode> parent = root;
        std::string cur_path;

        for (size_t i = 0; i + 1 < parts.size(); ++i) {
            cur_path += "/" + parts[i];
            auto it = dir_map.find(cur_path);
            if (it == dir_map.end()) {
                auto dir = std::make_shared<TreeNode>();
                dir->name = parts[i];
                dir->full_path = cur_path;
                dir->is_directory = true;
                parent->children.push_back(dir);
                dir_map[cur_path] = dir;
                parent = dir;
            } else {
                parent = it->second;
            }
        }

        auto file_node = std::make_shared<TreeNode>();
        file_node->name = parts.back();
        file_node->full_path = cur_path + "/" + parts.back();
        file_node->is_directory = false;
        file_node->file = std::make_shared<RecoveredFile>(f);
        parent->children.push_back(file_node);
    }

    sort_and_aggregate(*root);
    return root;
}

std::string sanitize_relative_path(const std::string& full_path) {
    auto is_win_reserved_stem = [](const std::string& s) {
        size_t dot = s.find('.');
        std::string stem = (dot == std::string::npos) ? s : s.substr(0, dot);
        std::string up;
        up.reserve(stem.size());
        for (char c : stem) {
            up.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        if (up == "CON" || up == "PRN" || up == "AUX" || up == "NUL") return true;
        if (up.size() == 4 && (up.rfind("COM", 0) == 0 || up.rfind("LPT", 0) == 0) &&
            up[3] >= '1' && up[3] <= '9') {
            return true;
        }
        return false;
    };

    auto parts = split_path(full_path);
    std::string out;
    for (auto part : parts) {
        if (part == "." || part == "..") {
            part = "_";
        }
        // Replace characters disallowed on Windows/FAT/NTFS destinations for cross-platform safety
        for (char& c : part) {
            unsigned char uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || c == ':' || c == '*' || c == '?' ||
                c == '"' || c == '<' || c == '>' || c == '|') {
                c = '_';
            }
        }
        // Win32 strips trailing spaces and dots from path components; replace them safely
        if (!part.empty() && (part.back() == ' ' || part.back() == '.')) {
            part.back() = '_';
        }
        if (is_win_reserved_stem(part)) {
            part.insert(part.begin(), '_');
        }
        if (part.empty()) part = "unnamed";
        if (!out.empty()) out.push_back('/');
        out += part;
    }
    return out.empty() ? "recovered_file" : out;
}

} // namespace oer
