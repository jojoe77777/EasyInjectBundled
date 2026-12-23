#pragma once
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <optional>
#include <string>
#include <vector>

namespace ProcessTree {
struct Process {
    DWORD id;
    DWORD parentId;
    std::wstring exeName;
};

inline std::vector<Process> snapshot() {
    std::vector<Process> processes;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return processes;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            processes.push_back({entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile});
        } while (Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return processes;
}

// Only the IDs, which is much cheaper than a snapshot. Empty if they cannot be read.
inline std::vector<DWORD> ids() {
    std::vector<DWORD> ids(16384);
    const DWORD capacity = static_cast<DWORD>(ids.size() * sizeof(DWORD));
    DWORD size = 0;
    if (!K32EnumProcesses(ids.data(), capacity, &size) || size == capacity) size = 0;
    ids.resize(size / sizeof(DWORD));
    return ids;
}

inline std::optional<ULONGLONG> creationTime(DWORD id) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
    if (!process) return std::nullopt;
    FILETIME created{}, exited{}, kernel{}, user{};
    const BOOL ok = GetProcessTimes(process, &created, &exited, &kernel, &user);
    CloseHandle(process);
    if (!ok) return std::nullopt;
    return (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
}

inline ULONGLONG now() {
    FILETIME time{};
    GetSystemTimeAsFileTime(&time);
    return (static_cast<ULONGLONG>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

inline bool startedWithin(DWORD id, ULONGLONG milliseconds) {
    const auto created = creationTime(id);
    return created && now() >= *created && now() - *created < milliseconds * 10000;
}

// Windows keeps a process's parent ID after the parent exits and then reuses that ID, so a new game can
// look like the parent of an old, unrelated process. A real child never starts before its parent. A child
// whose start time cannot be read has exited or belongs to another user, so the game did not start it.
template <typename CreationTime>
bool isChildOf(DWORD child, DWORD parent, CreationTime&& timeOf) {
    const std::optional<ULONGLONG> childTime = timeOf(child);
    if (!childTime) return false;
    const std::optional<ULONGLONG> parentTime = timeOf(parent);
    return !parentTime || *childTime >= *parentTime;
}

// True while the process that had this ID at that creation time is still running.
inline bool isRunning(DWORD id, ULONGLONG created) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, id);
    if (!process) return false;
    // While this handle is open the ID cannot be given to another process.
    const bool running = creationTime(id) == created && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
    CloseHandle(process);
    return running;
}

inline bool isChildOf(DWORD child, DWORD parent) { return isChildOf(child, parent, creationTime); }

inline bool isJava(const std::wstring& exeName) {
    return _wcsicmp(exeName.c_str(), L"java.exe") == 0 || _wcsicmp(exeName.c_str(), L"javaw.exe") == 0;
}

// Oracle's javapath java.exe and relauncher mods run the game in a second java process. Other children, such as the
// console host or a helper that a mod started, say nothing about the parent. Returns 0 if there is no such child.
template <typename IsGame, typename CreationTime>
DWORD findGameChild(const std::vector<Process>& processes, DWORD parent, IsGame&& isGame, CreationTime&& timeOf) {
    const auto child = std::find_if(processes.begin(), processes.end(), [&](const Process& process) {
        return process.parentId == parent && isJava(process.exeName) && isChildOf(process.id, parent, timeOf) &&
            isGame(process.id);
    });
    return child == processes.end() ? 0 : child->id;
}
}
