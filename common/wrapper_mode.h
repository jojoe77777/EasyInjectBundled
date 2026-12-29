#pragma once
// Included after the frontend's updater, resource and prelaunch.txt helpers; shared by compatibility, reduced and lite frontends.
// toolscreen-wrapper.exe starts the installed copy of this program before each start of the game. It gets no arguments of the game.
#include "wrapper_install.h"
#include <thread>

namespace WrapperMode {
// Exit codes for the wrapper.
constexpr int GO_ON = 0, UPDATE_IS_READY = 20, PRELAUNCH_FAILED = 21;

// Modrinth App ends a launch that takes longer than 120 seconds. Less than leastMs is not enough for an update.
struct Limits {
    UINT questionMs = 60000;
    DWORD totalMs = 90000, leastMs = 20000;
};
static Limits modrinthLimits;
}

static bool isNumber(const std::wstring& text) { return !text.empty() && text.find_first_not_of(L"0123456789") == text.npos; }

// The folder that has the wrapper. The wrapper starts this program from that folder, or an update from run\<number>\update in it.
static fs::path getWrapperDir() {
    const auto dir = getExeDir(), launchDir = iequalsW(dir.filename().wstring(), L"update") ? dir.parent_path() : dir;
    const auto hasWrapper = [](const fs::path& path) { return WrapperInstall::isThere(path / WrapperCommand::FILE_NAME); };
    if (hasWrapper(dir)) return dir;
    const auto runDir = launchDir.parent_path();
    const bool isLaunch = isNumber(launchDir.filename().wstring()) && iequalsW(runDir.filename().wstring(), L"run");
    if (isLaunch && hasWrapper(runDir.parent_path())) return runDir.parent_path();
    return getPreferredPersistentDllDir() / L"wrapper";
}

// In the order in which they are installed. A missing architecture is left out, but not x64.
static std::vector<WrapperInstall::File> getWrapperFiles() {
    std::map<std::string, std::vector<uint8_t>> resources;
    for (const auto& entry : getEmbeddedResourceEntries()) {
        std::vector<uint8_t> data;
        if (loadEmbeddedResourceBytes(entry.resourceId, data)) resources[toLower(entry.fileName)] = std::move(data);
    }
    std::vector<WrapperInstall::File> files;
    for (const std::string arch : {"x64", "arm64"}) {
        const std::string logger = "liblogger_" + arch + ".dll", toolscreen = "toolscreen_" + arch + ".dll",
                          layer = "vk_layer_toolscreen_obs_redirect.json";
        const bool isComplete = resources.count(logger) && resources.count(toolscreen);
        if (!isComplete && arch != "x64") continue;
        if (!isComplete) throw std::runtime_error("This installer has no files for x64 Java");
        files.push_back({fs::path(arch) / logger, resources[logger]});
        if (resources.count(layer)) files.push_back({fs::path(arch) / L"VK_LAYER_TOOLSCREEN_obs_redirect.json", resources[layer]});
        files.push_back({fs::path(arch) / L"Toolscreen.dll", std::move(resources[toolscreen])});
    }
    if (!resources.count(WrapperCommand::FILE_NAME)) throw std::runtime_error("This installer has no " + std::string(WrapperCommand::FILE_NAME));
    const auto program = readTextFile(getExePath());
    if (program.empty()) throw ConfigFile::Error("Cannot read the installer", getExePath(), ERROR_ACCESS_DENIED);
    files.push_back({WrapperCommand::FILE_NAME, std::move(resources[WrapperCommand::FILE_NAME])});
    files.push_back({getStableExeFileName(), std::vector<uint8_t>(program.begin(), program.end())});
    return files;
}

static void installWrapperFiles(const fs::path& wrapperDir) {
    WrapperInstall::install(wrapperDir, getWrapperFiles(), fs::path(getStableExeFileName()).replace_extension(L".jar"));
}

/**
 * Install files mode: put the bundled files and this program into the folder of the wrapper. Shows no window.
 */
static int runInstallFilesMode() {
    try {
        installWrapperFiles(getWrapperDir());
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[" << g_projectName << "] " << e.what() << std::endl;
        return 1;
    }
}

static fs::path getStartedInstance() {
    wchar_t folder[32768]{};
    const DWORD length = GetEnvironmentVariableW(L"INST_DIR", folder, 32768);
    std::error_code error;
    if (length > 0 && length < 32768 && fs::is_directory(folder, error)) return fs::path(folder);
    return LauncherSupport::instanceRoot(fs::current_path());
}

static bool isModrinthInstance(const fs::path& instanceDir) {
    std::error_code error;
    return instanceDir.parent_path().filename() == L"profiles" && !fs::exists(instanceDir / L"instance.cfg", error) &&
        !fs::exists(instanceDir / L"instance.json", error);
}

// Ends this program when the time is over, whatever it waits for. The game then starts with the installed version.
static void endAfter(DWORD milliseconds) {
    std::thread([milliseconds] {
        Sleep(milliseconds);
        logMsg("[Updater] Stopped, because Modrinth App does not wait any longer");
        TerminateProcess(GetCurrentProcess(), WrapperMode::GO_ON);
    }).detach();
}

/**
 * Before launch mode: run prelaunch.txt and look for an update, which the wrapper then installs.
 * The wrapper passes its process id, which is the name of the folder for this launch.
 */
static int runBeforeLaunchMode(std::wstring launch) {
    const auto start = GetTickCount64();
    if (!isNumber(launch)) launch = std::to_wstring(GetCurrentProcessId());
    const fs::path instanceDir = getStartedInstance();
    WatcherProcess::keepPreviousLog(instanceDir / LOG_FILE_NAME);
    initLogging(instanceDir / LOG_FILE_NAME, false);
    logMsg("=== " + g_projectName + " v" + g_version + ", started by the wrapper command ===");

    // Stops a watcher that is left over from a setup with a pre-launch command.
    const WatcherProcess::Turn turn(getWatcherInstance(instanceDir), instanceDir);

    fs::path prelaunchTxt = instanceDir / L"prelaunch.txt";
    if (!fs::exists(prelaunchTxt)) prelaunchTxt = LauncherSupport::prelaunchFile(instanceDir);
    if (!runPrelaunchTxt(prelaunchTxt)) {
        logMsg("A line of prelaunch.txt failed, so the game does not start");
        return WrapperMode::PRELAUNCH_FAILED;
    }

    wchar_t noUpdate[8]{};
    GetEnvironmentVariableW(L"TOOLSCREEN_NO_UPDATE", noUpdate, 8);
    const fs::path wrapperDir = getWrapperDir(), updateDir = wrapperDir / L"run" / launch / L"update";
    if (std::wstring(noUpdate) == L"1" || WrapperInstall::isThere(wrapperDir / L"no-update-check")) {
        logMsg("[Updater] Skipped: the update check is turned off");
        return WrapperMode::GO_ON;
    }
    const bool isModrinth = isModrinthInstance(instanceDir);
    if (isModrinth) {
        const auto& limits = WrapperMode::modrinthLimits;
        const auto used = GetTickCount64() - start;
        if (used + limits.leastMs > limits.totalMs) {
            logMsg("[Updater] Skipped: prelaunch.txt took too long, and Modrinth App does not wait any longer");
            return WrapperMode::GO_ON;
        }
        endAfter(static_cast<DWORD>(limits.totalMs - used));
    }
    std::error_code ignored;
    try {
        fs::remove_all(updateDir, ignored);
        if (Updater::maybeUpdate(updateDir, isModrinth ? WrapperMode::modrinthLimits.questionMs : 0)) return WrapperMode::UPDATE_IS_READY;
    } catch (const std::exception& e) {
        logMsg("[Updater] Skipped: " + std::string(e.what()));
    }
    fs::remove_all(updateDir, ignored);
    return WrapperMode::GO_ON;
}
