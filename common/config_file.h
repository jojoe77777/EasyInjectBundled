#pragma once
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace ConfigFile {
// A file that could not be written or replaced, with the reason that Windows gave.
struct Error : std::runtime_error {
    std::filesystem::path file;
    DWORD code;
    Error(const std::string& message, const std::filesystem::path& file, DWORD code)
        : std::runtime_error(message + " (Windows error " + std::to_string(code) + ")"), file(file), code(code) {}
};
inline bool isInUse(DWORD error) {
    return error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED || error == ERROR_LOCK_VIOLATION;
}
// Virus scanners and indexers open a new file for a moment, and Windows does not rename an open file.
inline bool replaceFile(const wchar_t* from, const wchar_t* to) {
    for (int attempt = 0;; ++attempt) {
        if (MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        const DWORD error = GetLastError();
        if (!isInUse(error) || attempt == 20) return false;
        Sleep(50);
    }
}
inline void write(const std::filesystem::path& path, const std::string& text) {
    wchar_t temporary[MAX_PATH];
    if (!GetTempFileNameW(path.parent_path().wstring().c_str(), L"eic", 0, temporary))
        throw Error("Cannot create temporary config file", path, GetLastError());
    try {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(text.data(), static_cast<std::streamsize>(text.size()));
        output.close();
        if (!replaceFile(temporary, path.wstring().c_str()))
            throw Error("Cannot replace config file", path, GetLastError());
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
