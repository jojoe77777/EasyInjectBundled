#pragma once
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace ConfigFile {
// Virus scanners and indexers open a new file for a moment, and Windows does not rename an open file.
inline bool replaceFile(const wchar_t* from, const wchar_t* to) {
    for (int attempt = 0;; ++attempt) {
        if (MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        const DWORD error = GetLastError();
        const bool inUse = error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED || error == ERROR_LOCK_VIOLATION;
        if (!inUse || attempt == 20) return false;
        Sleep(50);
    }
}
inline void write(const std::filesystem::path& path, const std::string& text) {
    wchar_t temporary[MAX_PATH];
    if (!GetTempFileNameW(path.parent_path().wstring().c_str(), L"eic", 0, temporary))
        throw std::runtime_error("Cannot create temporary config file (Windows error " + std::to_string(GetLastError()) + ")");
    try {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(text.data(), static_cast<std::streamsize>(text.size()));
        output.close();
        if (!replaceFile(temporary, path.wstring().c_str()))
            throw std::runtime_error("Cannot replace config file (Windows error " + std::to_string(GetLastError()) + ")");
    } catch (...) {
        DeleteFileW(temporary);
        throw;
    }
}
inline void writeLines(const std::filesystem::path& path, const std::vector<std::string>& lines) {
    std::string text;
    for (const auto& line : lines) text += line + "\r\n";
    write(path, text);
}
}
