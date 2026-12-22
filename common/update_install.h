#pragma once
#include <windows.h>
#include <filesystem>
#include <stdexcept>
#include <string>

// Replaces the installed EXE with a downloaded one while the installed one is running. Windows does not
// let a running EXE be overwritten, but it can be renamed.
namespace UpdateInstall {
inline std::filesystem::path previousExe(std::filesystem::path target) {
    return target += L".update-old";
}

// The previous EXE is still running when it is replaced, so a later start has to delete it.
inline void removePreviousExe(const std::filesystem::path& target) {
    DeleteFileW(previousExe(target).c_str());
}

// Virus scanners can hold a file open for a moment.
inline bool renameWithRetry(const std::filesystem::path& from, const std::filesystem::path& to) {
    for (int attempt = 0;; ++attempt) {
        if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
        const DWORD error = GetLastError();
        if ((error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED) || attempt == 20) {
            SetLastError(error);
            return false;
        }
        Sleep(250);
    }
}

// A watcher that waits for the game runs from the installed EXE. It needs a moment to exit after the
// installer has taken its turn.
inline void copyWithRetry(const std::filesystem::path& from, const std::filesystem::path& to) {
    std::error_code error;
    for (int attempt = 0; attempt <= 20; ++attempt) {
        if (attempt) Sleep(250);
        if (std::filesystem::copy_file(from, to, std::filesystem::copy_options::overwrite_existing, error)) return;
    }
    throw std::filesystem::filesystem_error("copy_file", from, to, error);
}

// Throws if the update could not be installed; the installed EXE is then unchanged.
inline void replaceExe(const std::filesystem::path& downloaded, const std::filesystem::path& target) {
    const auto previous = previousExe(target);
    const bool hadTarget = GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (hadTarget && !renameWithRetry(target, previous))
        throw std::runtime_error("Cannot rename the installed EXE (Windows error " + std::to_string(GetLastError()) + ")");
    if (!CopyFileW(downloaded.c_str(), target.c_str(), FALSE)) {
        const DWORD error = GetLastError();
        if (hadTarget) renameWithRetry(previous, target);
        else DeleteFileW(target.c_str());
        throw std::runtime_error("Cannot write the new EXE (Windows error " + std::to_string(error) + ")");
    }
}
}
