#pragma once
#include "payload_install.h"
#include "update_install.h"
#include "wrapper_command.h"

// The folder that the wrapper command of every instance points to. Its files are used by running games, which does not stop an
// installation: Windows lets a running EXE and a loaded DLL be renamed.
namespace WrapperInstall {
struct File {
    std::filesystem::path name; // In the folder.
    std::vector<uint8_t> data;
};

// One installation at a time. The JAR uses the same name.
class Lock {
    HANDLE mutex_ = CreateMutexW(nullptr, FALSE, L"Local\\ToolscreenWrapperInstall");

  public:
    explicit Lock(DWORD timeoutMs = 30000) {
        if (mutex_ && WaitForSingleObject(mutex_, timeoutMs) == WAIT_TIMEOUT) {
            CloseHandle(mutex_);
            throw std::runtime_error("Another installation is still running");
        }
    }
    ~Lock() {
        if (!mutex_) return;
        ReleaseMutex(mutex_);
        CloseHandle(mutex_);
    }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
};

inline bool isThere(const std::filesystem::path& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

inline std::filesystem::path numbered(const std::filesystem::path& path, const wchar_t* kind) {
    for (int number = 1;; ++number) {
        const std::filesystem::path result = path.wstring() + kind + std::to_wstring(number);
        if (!isThere(result)) return result;
    }
}

// Files that a game or a wrapper still uses stay until a later installation.
inline void removeLeftovers(const std::filesystem::path& folder) {
    std::error_code error;
    for (std::filesystem::directory_iterator it(folder, error), end; !error && it != end; it.increment(error)) {
        const auto name = it->path().filename().wstring();
        if (name.find(L".old-") != name.npos || name.find(L".new-") != name.npos) DeleteFileW(it->path().c_str());
    }
}

inline void write(const std::filesystem::path& path, const std::vector<uint8_t>& data) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    const bool ok = file != INVALID_HANDLE_VALUE && WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
        written == data.size() && FlushFileBuffers(file);
    const DWORD error = GetLastError();
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (!ok) throw ConfigFile::Error("Cannot write " + path.filename().u8string(), path, error);
}

struct Change {
    std::filesystem::path target, added, old; // The path of the new file until it is in place, and of the old one after that.
    bool isDone = false;
};

// Moves the old file away and the new one, if there is one, into its place. While a virus scanner holds one of them, the old file
// goes back before each wait, because a launcher can start the wrapper at that moment.
inline void replace(Change& change) {
    for (int attempt = 0;; ++attempt) {
        DWORD error = ERROR_SUCCESS;
        if (isThere(change.target)) {
            const auto old = numbered(change.target, L".old-");
            if (MoveFileExW(change.target.c_str(), old.c_str(), 0)) change.old = old;
            else error = GetLastError();
        }
        if (!error && !change.added.empty() && !MoveFileExW(change.added.c_str(), change.target.c_str(), 0)) {
            error = GetLastError();
            if (!change.old.empty() && UpdateInstall::renameWithRetry(change.old, change.target)) change.old.clear();
        }
        if (!error) break;
        if (!ConfigFile::isInUse(error) || attempt == 20) throw ConfigFile::Error("Cannot replace " + change.target.filename().u8string(), change.target, error);
        Sleep(250);
    }
    change.isDone = true;
}

// Puts all files in place in their order and then removes the other helper, or leaves everything as it was and throws. The helper has
// to be the last file: when an update is stopped in the middle, the old one is still there and asks again.
inline void install(const std::filesystem::path& folder, const std::vector<File>& files, const std::filesystem::path& otherHelper) {
    const Lock lock;
    for (const auto& file : files) std::filesystem::create_directories((folder / file.name).parent_path());
    std::vector<std::filesystem::path> folders{folder};
    for (const auto& file : files)
        if (file.name.has_parent_path()) folders.push_back(folder / file.name.parent_path());
    for (const auto& path : folders) removeLeftovers(path);

    std::vector<Change> changes;
    try {
        for (const auto& file : files) {
            const auto target = folder / file.name;
            if (PayloadInstall::matches(target, file.data)) continue;
            changes.push_back({target, numbered(target, L".new-")});
            write(changes.back().added, file.data);
        }
        if (isThere(folder / otherHelper)) changes.push_back(Change{folder / otherHelper});
        for (auto& change : changes) replace(change);
    } catch (...) {
        for (auto change = changes.rbegin(); change != changes.rend(); ++change) {
            if (change->isDone && !change->added.empty() && !DeleteFileW(change->target.c_str()))
                UpdateInstall::renameWithRetry(change->target, numbered(change->target, L".old-"));
            if (!change->old.empty()) UpdateInstall::renameWithRetry(change->old, change->target);
            if (!change->added.empty()) DeleteFileW(change->added.c_str());
        }
        throw;
    }
    for (const auto& change : changes)
        if (!change.old.empty()) DeleteFileW(change.old.c_str());
}

// What a launcher cannot have in the path of a wrapper command.
enum class Limit { None, Space, Dollar };

// The path of the wrapper for the settings of a launcher. The folder has to exist. Its short path can do without the character that
// the launcher cannot take. The file keeps its name, by which it is recognized later.
inline std::string commandPath(const std::filesystem::path& folder, Limit limit) {
    const auto isUsable = [limit](const std::string& path) {
        for (const char c : path)
            if ((limit == Limit::Space && WrapperCommand::isSpace(c)) || (limit == Limit::Dollar && c == '$')) return false;
        return true;
    };
    auto path = folder.generic_u8string();
    if (!isUsable(path)) {
        std::wstring name(32768, L'\0');
        const DWORD length = GetShortPathNameW(folder.c_str(), name.data(), static_cast<DWORD>(name.size()));
        name.resize(length < name.size() ? length : 0);
        path = std::filesystem::path(name).generic_u8string();
    }
    if (path.empty() || !isUsable(path)) {
        using Problem = WrapperCommand::Unsupported::Problem;
        throw WrapperCommand::Unsupported(limit == Limit::Space ? Problem::Space : Problem::Dollar, folder.u8string());
    }
    return path + "/" + WrapperCommand::FILE_NAME;
}
}
