#pragma once
// Included after the frontend's process, payload and injection helpers; shared by compatibility, reduced and lite
// frontends.
static void logWatcher(const std::string& message) { logMsg("[" + g_projectName + "] " + message); }

// A folder of another program, without the name of the Windows user.
static std::string describeFolder(const std::wstring& folder) {
    const auto text = normalizePathForCompare(folder), profile = normalizePathForCompare(_wgetenv(L"USERPROFILE") ? _wgetenv(L"USERPROFILE") : L"");
    const bool inProfile = !profile.empty() && _wcsnicmp(text.c_str(), profile.c_str(), profile.size()) == 0 &&
        (text.size() == profile.size() || text[profile.size()] == L'/');
    return inProfile ? "%USERPROFILE%" + toUtf8(text.substr(profile.size())) : toUtf8(text);
}

static DWORD findGameChild(const std::vector<ProcessTree::Process>& processes, DWORD parent) {
    return ProcessTree::findGameChild(processes, parent, [parent](DWORD id) {
        const auto command = toUtf8(ProcessUtils::getProcessCommandLine(id));
        if (command.empty()) return true; // A process that just started cannot be read yet.
        if (!LauncherSupport::isMinecraft(command)) return false;
        // A helper can get the game's Java options or its class as an argument, but it has another main class.
        const auto main = LauncherSupport::mainClass(command);
        return main.empty() || LauncherSupport::runsGameClass(command) ||
            main == LauncherSupport::mainClass(toUtf8(ProcessUtils::getProcessCommandLine(parent)));
    }, ProcessTree::creationTime);
}

// Finds the game of this instance among the java processes, and logs once why another one is not the game.
class GameSearch {
    PathSet folders_;
    std::wstring instId_;
    ULONGLONG started_; // When the pre-launch command started, or 0.
    DWORD parentId_ = ProcessUtils::getParentProcessId(GetCurrentProcessId());
    int polls_ = 0;
    std::set<DWORD> java_, rejected_, helpers_;
    std::map<DWORD, std::string> reasons_;
    bool isUndecided_ = false;

    // For a process that can still turn out to be the game.
    bool skip(DWORD id, const std::string& reason) {
        isUndecided_ = true;
        if (reasons_[id] != reason) logWatcher("Skipped PID " + std::to_string(id) + ": " + reason);
        reasons_[id] = reason;
        return false;
    }

    bool reject(DWORD id, const std::string& reason) {
        logWatcher("Skipped PID " + std::to_string(id) + ": " + reason);
        rejected_.insert(id);
        return false;
    }

    bool isGame(const std::vector<ProcessTree::Process>& processes, DWORD id, ULONGLONG created, bool isRestart) {
        // Our parent has usually exited by now, so the game may have been given its process ID.
        if (id == parentId_ && ProcessTree::isChildOf(GetCurrentProcessId(), id)) return reject(id, "it started this watcher");

        BOOL is32Bit = FALSE;
        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, id);
        const DWORD error = process ? ERROR_SUCCESS : GetLastError();
        if (process) {
            IsWow64Process(process, &is32Bit);
            CloseHandle(process);
        }
        const auto folder = ProcessUtils::getProcessWorkingDirectory(id), command = ProcessUtils::getProcessCommandLine(id);
        if (folder.empty() || command.empty()) {
            const bool wasUndecided = isUndecided_;
            skip(id, "it cannot be read" + (error ? " (Windows error " + std::to_string(error) + ")" : std::string(" yet")));
            if (error) isUndecided_ = wasUndecided; // Java services stay unreadable, so do not look at them in every poll.
            return false;
        }
        const bool isMinecraft = isLikelyMinecraftCommandLine(command);
        // The folder of a 32-bit process is not read correctly, so this may be the game of another instance.
        if (is32Bit)
            return reject(id, isMinecraft ? "this game runs on 32-bit Java, which " + g_projectName +
                " does not support. Choose a 64-bit Java in the launcher" : std::string("it is not a Minecraft game"));
        if (!containsDir(folders_, folder)) return reject(id, "it runs in another folder, " + describeFolder(folder));
        const auto instId = ProcessUtils::getProcessEnvVar(id, L"INST_ID");
        if (!instId_.empty() && !instId.empty() && instId_ != instId)
            return reject(id, "it belongs to another instance (INST_ID)");
        // Mods also start helpers, so for a restarted game only the main class counts.
        if (isRestart ? !LauncherSupport::runsGameClass(toUtf8(command)) : !isMinecraft) {
            helpers_.insert(id);
            return reject(id, "its main class is not one of a Minecraft game");
        }
        if (created && WatcherProcess::isFromEarlierLaunch(created, started_))
            return reject(id, "an older game of this instance is still running");
        if (DllInjector::isPendingJavaShim(id)) return skip(id, "it may still start the JVM in another process");
        if (const DWORD child = findGameChild(processes, id))
            return skip(id, "it started the game in another process, PID " + std::to_string(child));
        return true;
    }

public:
    GameSearch(PathSet folders, std::wstring instId, ULONGLONG started)
        : folders_(std::move(folders)), instId_(std::move(instId)), started_(started) {}

    // Returns 0 if the game is not there. With a time, only processes that started later are looked at.
    DWORD find(const std::vector<ProcessTree::Process>& processes, ULONGLONG newerThan = 0) {
        std::set<DWORD> java;
        for (const auto& process : processes)
            if (ProcessTree::isJava(process.exeName)) java.insert(process.id);
        // Polls that find nothing new are not logged, or a long download would fill the log.
        if (++polls_ == 1 || java != java_)
            logWatcher("Poll #" + std::to_string(polls_) + ": " + std::to_string(java.size()) + " Java process(es)");
        java_ = std::move(java);
        // The wait can last long enough for the game to be given the ID of a process checked earlier.
        const auto forgetExited = [this](auto& ids, auto idOf) {
            for (auto it = ids.begin(); it != ids.end();) it = java_.count(idOf(*it)) ? std::next(it) : ids.erase(it);
        };
        forgetExited(rejected_, [](DWORD id) { return id; });
        forgetExited(helpers_, [](DWORD id) { return id; });
        forgetExited(reasons_, [](const auto& entry) { return entry.first; });

        isUndecided_ = false;
        for (const auto& process : processes) {
            if (!java_.count(process.id) || rejected_.count(process.id)) continue;
            const ULONGLONG created = ProcessTree::creationTime(process.id).value_or(0);
            if (newerThan && created <= newerThan) continue;
            if (isGame(processes, process.id, created, newerThan != 0)) return process.id;
        }
        return 0;
    }

    bool isUndecided() const { return isUndecided_; }

    // Whether a java process of this instance can still become the game or start it.
    bool hasCandidates() const { return isUndecided_ || !helpers_.empty(); }
};

// A second attempt starts only after the first one has ended, and at most waitMs go into waiting for a program that
// has the file open.
static DllInjector::InjectionResult loadIntoGame(DWORD gameId, const fs::path& dll, int waitMs = 2000) {
    const ULONGLONG deadline = GetTickCount64() + waitMs;
    for (bool isSecond = false;; isSecond = true) {
        const DWORD fileError = PayloadInstall::waitUntilLoadable(dll, deadline);
        auto result = DllInjector::injectDll(gameId, dll);
        if (result.success) return result;
        if (fileError) result.error += "; opening the file gives Windows error " + std::to_string(fileError);
        if (isSecond || !result.canRetry) return result;
        logWatcher("First attempt failed: " + dll.filename().u8string() + " - " + result.error + ". Trying again.");
        Sleep(100);
    }
}

static bool injectPayload(DWORD gameId) {
    // Pick the DLLs for the architecture the JVM runs as, which is not
    // always this installer's own architecture on ARM64 Windows.
    const std::string payloadArch = DllInjector::getPayloadArchitecture(gameId);
    logWatcher("Target process runs as " + payloadArch);

    // Another version may have replaced the files during the wait.
    auto dlls = extractEmbeddedResourcesToPersistentDir(payloadArch);
    if (dlls.paths.empty()) {
        logWatcher("No DLLs found - exiting");
        return false;
    }
    const std::wstring loggerDllName = L"liblogger_" + toWide(payloadArch) + L".dll";
    std::stable_partition(dlls.paths.begin(), dlls.paths.end(), [&](const fs::path& dll) {
        return iequalsW(dll.filename().wstring(), loggerDllName);
    });
    if (const auto created = ProcessTree::creationTime(gameId))
        logWatcher("The game started " + std::to_string(static_cast<long long>(ProcessTree::now() - *created) / 10000) + " ms ago");

    size_t successCount = 0;
    for (const auto& dll : dlls.paths) {
        const auto name = dll.filename().u8string();
        logWatcher("Injecting: " + name);
        // The game soon creates its Vulkan device, so do not hold up the other DLLs for the logger.
        const auto result = loadIntoGame(gameId, dll, iequalsW(dll.filename().wstring(), loggerDllName) ? 300 : 2000);
        if (result.success) {
            logWatcher("Injected: " + name);
            ++successCount;
            Sleep(100);
        } else {
            logWatcher("Failed: " + name + " - " + result.error);
        }
        if (result.gameExited) break;
    }
    for (const auto& name : dlls.missing) logWatcher("Failed: " + name + " - it could not be extracted");
    const size_t totalCount = dlls.paths.size() + dlls.missing.size();
    logWatcher("Injection complete: " + std::to_string(successCount) + "/" + std::to_string(totalCount));
    return successCount == totalCount;
}

/**
 * Watcher mode: wait for Java process and inject DLLs.
 */
static int runWatcherMode(const WatcherProcess::Launcher& launcher, ULONGLONG started) {
    // Determine working directory and log paths
    fs::path workingDir = fs::current_path();
    fs::path logDir = LauncherSupport::instanceRoot(workingDir);
    initLogging(logDir / LOG_FILE_NAME, true);

    logMsg("=== " + g_projectName + " v" + g_version + " Watcher Log ===");
    logMsg("Working directory: " + workingDir.u8string());

    // Get INST_ID from environment
    wchar_t instIdBuf[1024]{};
    DWORD instIdLen = GetEnvironmentVariableW(L"INST_ID", instIdBuf, 1024);
    std::wstring thisInstId = (instIdLen > 0) ? std::wstring(instIdBuf, instIdLen) : L"";

    // Determine valid target directories
    PathSet targetDirs;
    fs::path instanceRoot = resolveInstanceRootDir();
    addDirWithLinks(targetDirs, instanceRoot);
    if (fs::exists(instanceRoot / L"minecraft")) addDirWithLinks(targetDirs, instanceRoot / L"minecraft");
    if (fs::exists(instanceRoot / L".minecraft")) addDirWithLinks(targetDirs, instanceRoot / L".minecraft");

    logWatcher("Target instance directories:");
    for (auto& d : targetDirs) logWatcher("  - " + toUtf8(d));
    logWatcher("Our PID: " + std::to_string(GetCurrentProcessId()));

    const ULONGLONG startTime = GetTickCount64();
    const WatcherProcess::Turn turn(getWatcherInstance(instanceRoot), instanceRoot);
    GameSearch search(targetDirs, thisInstId, started);

    // This wait can last long after a failed launch.
    WatcherProcess::releaseInstanceFolder();
    const auto isFolderGone = [folder = getExeDir()] {
        std::error_code error;
        return !fs::exists(folder, error) && !error;
    };

    // Write the files before the game starts, so that injectPayload only has to compare them. On ARM64 Windows the
    // game's JVM can have another architecture, so files from the last game stay as they are there.
    std::error_code ignored;
    if (!DllInjector::isArm64Windows() || !fs::exists(getPreferredPersistentDllDir() / L"Toolscreen.dll", ignored)) {
        logWatcher("Extracting payload resources to: " + getPreferredPersistentDllDir().u8string());
        extractEmbeddedResourcesToPersistentDir(
            DllInjector::currentProcessMachine() == IMAGE_FILE_MACHINE_ARM64 ? "arm64" : "x64");
    }

    const auto shouldStop = [&](long long elapsed) {
        if (turn.isOver())
            logWatcher("Stopped by a newer launch or the installer");
        else if (isFolderGone())
            logWatcher("Stopped because the instance folder was moved or deleted");
        else if (!WatcherProcess::shouldKeepWaiting(elapsed, launcher))
            logWatcher("Timeout waiting for Java process");
        else
            return false;
        closeLogging();
        return true;
    };
    // Look again immediately before injection, so that a javaw shim that just spawned its JVM is never the target.
    const auto isStillGame = [](DWORD id) {
        const auto processes = ProcessTree::snapshot();
        const bool runs = std::any_of(processes.begin(), processes.end(), [id](const auto& process) { return process.id == id; });
        return runs && !findGameChild(processes, id);
    };

    // A Minecraft window can take minutes to appear on slow machines, so do not wait for it.
    DWORD gameId = 0;
    std::vector<DWORD> knownIds;
    ULONGLONG lastLook = 0;
    for (;;) {
        const long long elapsed = GetTickCount64() - startTime;
        if (shouldStop(elapsed)) return 1;
        // A snapshot takes milliseconds, so look only if a process started or ended, and once per second in any case.
        auto ids = ProcessTree::ids();
        if (ids.empty() || ids != knownIds || search.isUndecided() || GetTickCount64() - lastLook >= 1000) {
            knownIds = std::move(ids);
            lastLook = GetTickCount64();
            gameId = search.find(ProcessTree::snapshot());
            if (gameId && isStillGame(gameId)) break;
            if (gameId) knownIds.clear();
        }
        releaseLogFile();
        Sleep(WatcherProcess::pollInterval(elapsed));
    }
    logWatcher("Found matching process: PID " + std::to_string(gameId));
    const auto created = ProcessTree::creationTime(gameId);
    bool injected = injectPayload(gameId);

    // Some mods for old Minecraft versions restart the game in a second JVM. The first one can exit shortly before.
    ULONGLONG lastRun = GetTickCount64();
    const ULONGLONG restartDeadline = lastRun + 60000;
    while (injected && created && GetTickCount64() < restartDeadline) {
        releaseLogFile();
        Sleep(500);
        if (turn.isOver()) logWatcher("Stopped by a newer launch or the installer");
        if (turn.isOver() || isFolderGone()) break;
        const bool isRunning = ProcessTree::isRunning(gameId, *created);
        if (isRunning) lastRun = GetTickCount64();
        const DWORD restarted = search.find(ProcessTree::snapshot(), *created);
        if (restarted && isStillGame(restarted)) {
            logWatcher("The game was restarted in another process: PID " + std::to_string(restarted));
            injected = injectPayload(restarted);
            break;
        }
        if (!isRunning && (!search.hasCandidates() || GetTickCount64() - lastRun > 10000)) break;
    }
    closeLogging();
    return injected ? 0 : 1;
}
