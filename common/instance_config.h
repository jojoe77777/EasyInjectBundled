#pragma once
// Included after the frontend's process helpers and getStableExeFileName; shared by compatibility, reduced and lite frontends.
#include "config_file.h"
#include "installer_texts.h"
#include "instance_cfg.h"
#include "instance_json.h"
#include "launcher_support.h"
#include "wrapper_install.h"
#include <optional>

static fs::path resolveInstanceRootDir();

// Changes the commands in instance.cfg of Prism Launcher and MultiMC and in instance.json of ATLauncher.
namespace InstanceConfig {

struct InstallResult {
    bool success;
    InstallerTexts::Failure failure = {};
    bool cancelled = false; // By the user, who does not need another window about it.
};

static std::vector<std::wstring> atLauncherImageNames = {L"ATLauncher.exe"};

static bool ensureAtLauncherClosed(bool isUninstalling) {
    for (;;) {
        bool running = !ProcessUtils::findProcessesByImageNames(atLauncherImageNames).empty();
        for (const auto& process : ProcessUtils::findProcessesByImageNames({L"java.exe", L"javaw.exe"})) {
            if (LauncherSupport::isAtLauncher(toUtf8(ProcessUtils::getProcessCommandLine(process.processId)))) running = true;
        }
        if (!running) return true;
        if (InstallerWindow::show(InstallerTexts::closeAtLauncher(brand(), isUninstalling)) != InstallerTexts::TryAgain) return false;
    }
}

static InstanceCfg::Lines readLines(const fs::path& file) {
    std::ifstream fin(file);
    if (!fin.is_open()) throw ConfigFile::Error("Cannot read config file", file, ERROR_ACCESS_DENIED);
    InstanceCfg::Lines lines;
    std::string line;
    while (std::getline(fin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
    }
    if (fin.bad()) throw ConfigFile::Error("Cannot read config file", file, ERROR_ACCESS_DENIED);
    return lines;
}

static InstanceJson::Json readJson(const fs::path& file) {
    std::ifstream fin(file, std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(fin)), std::istreambuf_iterator<char>());
    if (!fin || fin.bad()) throw ConfigFile::Error("Cannot read config file", file, ERROR_ACCESS_DENIED);
    return InstanceJson::parse(text);
}

// The settings that Prism Launcher and MultiMC use for all instances. Empty if the instances are in another folder.
static InstanceCfg::Lines readLauncherCfg(const fs::path& instanceDir) {
    const auto folder = instanceDir.parent_path().parent_path();
    for (const auto* name : {L"prismlauncher.cfg", L"multimc.cfg"}) {
        std::error_code error;
        if (fs::exists(folder / name, error)) return readLines(folder / name);
    }
    return {};
}

static InstanceJson::Json readLauncherJson(const fs::path& instanceDir) {
    const auto file = instanceDir.parent_path().parent_path() / L"configs" / L"ATLauncher.json";
    std::error_code error;
    if (!fs::exists(file, error)) return InstanceJson::Json::object();
    auto root = InstanceJson::Json::parse(readTextFile(file), nullptr, false);
    return root.is_object() ? root : InstanceJson::Json::object();
}

// MultiMC keeps the version that Prism Launcher wrote into an instance which was imported from there, but has its own format.
static InstanceCfg::Lines readInstanceCfg(const fs::path& cfgFile) {
    auto lines = readLines(cfgFile);
    const auto folder = cfgFile.parent_path().parent_path().parent_path();
    std::error_code error;
    if (fs::exists(folder / L"multimc.cfg", error) && !fs::exists(folder / L"prismlauncher.cfg", error))
        InstanceCfg::set(lines, "ConfigVersion", std::nullopt);
    return lines;
}

// The brand as it is in the file names of the installer.
static std::string installerName() { return fs::path(getStableExeFileName()).stem().u8string(); }

static InstanceCfg::Lines installedCfg(const fs::path& cfgFile, const fs::path& wrapperDir) {
    const auto lines = readInstanceCfg(cfgFile);
    const auto path = WrapperInstall::commandPath(wrapperDir, InstanceCfg::isQt(lines) ? WrapperInstall::Limit::Dollar : WrapperInstall::Limit::None);
    return InstanceCfg::install(lines, readLauncherCfg(cfgFile.parent_path()), path, installerName());
}

static std::string installedJson(const fs::path& jsonFile, const fs::path& wrapperDir) {
    return InstanceJson::install(readJson(jsonFile), readLauncherJson(jsonFile.parent_path()),
                                 WrapperInstall::commandPath(wrapperDir, WrapperInstall::Limit::Space), installerName());
}

// Without a folder for the wrapper, these two remove our commands.
static InstallResult changeCfg(const fs::path& cfgFile, const fs::path& wrapperDir) {
    try {
        const auto folder = cfgFile.parent_path();
        if (!wrapperDir.empty()) {
            const auto installed = installedCfg(cfgFile, wrapperDir);
            ReplacedCommand::save(folder, InstanceCfg::currentWrapper(readInstanceCfg(cfgFile)));
            ConfigFile::writeLines(cfgFile, installed);
        } else {
            ConfigFile::writeLines(cfgFile, InstanceCfg::uninstall(readInstanceCfg(cfgFile), readLauncherCfg(folder), installerName(), ReplacedCommand::read(folder)));
        }
        return {true};
    } catch (const std::exception& e) {
        return {false, InstallerTexts::failureOf(e)};
    }
}

static InstallResult changeJson(const fs::path& jsonFile, const fs::path& wrapperDir) {
    if (!ensureAtLauncherClosed(wrapperDir.empty())) return {false, {}, true};
    try {
        // instance.json from before an installation that turned the commands on. The JAR uses the same name.
        const fs::path copy = jsonFile.wstring() + L".before-toolscreen";
        const auto root = readJson(jsonFile), general = readLauncherJson(jsonFile.parent_path());
        if (!wrapperDir.empty()) {
            const auto installed = installedJson(jsonFile, wrapperDir);
            const auto current = InstanceJson::currentWrapper(root, general);
            if (InstanceJson::needsCopy(root, general, fs::exists(copy))) ConfigFile::write(copy, readTextFile(jsonFile));
            else if (!current.isOurs && InstanceJson::isEnabled(InstanceJson::launcherOf(root), general)) DeleteFileW(copy.c_str()); // The player has changed the commands since.
            ReplacedCommand::save(jsonFile.parent_path(), current);
            ConfigFile::write(jsonFile, installed);
            return {true};
        }
        InstanceJson::Json before;
        try {
            before = readJson(copy);
        } catch (const std::exception&) {}
        ConfigFile::write(jsonFile, InstanceJson::uninstall(root, general, installerName(), before, ReplacedCommand::read(jsonFile.parent_path())));
        DeleteFileW(copy.c_str());
        ReplacedCommand::discard(jsonFile.parent_path());
        return {true};
    } catch (const std::exception& e) {
        return {false, InstallerTexts::failureOf(e)};
    }
}

// Whether the launcher starts this instance with our wrapper command, so that an old pre-launch command has nothing left to do.
static bool usesWrapper(const fs::path& instanceDir) {
    try {
        if (fs::exists(instanceDir / L"instance.cfg")) return InstanceCfg::usesWrapper(readInstanceCfg(instanceDir / L"instance.cfg"), readLauncherCfg(instanceDir));
        if (fs::exists(instanceDir / L"instance.json")) return InstanceJson::usesWrapper(readJson(instanceDir / L"instance.json"), readLauncherJson(instanceDir));
    } catch (const std::exception&) {}
    return false;
}

/**
 * Kill launcher processes (Prism/MultiMC) before modifying config.
 */
static std::vector<std::wstring> launcherImageNames = {L"prismlauncher.exe", L"multimc.exe"};
static std::vector<std::wstring> savedLauncherCommands;

static void saveLaunchers() {
    for (const auto& launcher : ProcessUtils::findProcessesByImageNames(launcherImageNames)) {
        const auto path = ProcessUtils::getProcessExecutablePath(launcher.processId);
        if (path.empty()) continue;
        const auto command = toWide(LauncherSupport::restartCommand(toUtf8(path),
            toUtf8(ProcessUtils::getProcessCommandLine(launcher.processId)),
            toUtf8(ProcessUtils::getProcessWorkingDirectory(launcher.processId))));
        if (std::find(savedLauncherCommands.begin(), savedLauncherCommands.end(), command) == savedLauncherCommands.end())
            savedLauncherCommands.push_back(command);
    }
}

static std::wstring launcherName(const std::wstring& imageName) {
    if (iequalsW(imageName, L"prismlauncher.exe")) return L"Prism Launcher";
    if (iequalsW(imageName, L"multimc.exe")) return L"MultiMC";
    return fs::path(imageName).stem().wstring();
}

// The installer has no console, and its windows do not show Windows errors.
static void logProblem(const std::string& problem) {
    initLogging(resolveInstanceRootDir() / LOG_FILE_NAME, true);
    logMsg("[" + g_projectName + "] " + problem);
    closeLogging();
}

static auto findProcesses = &ProcessUtils::findProcessesByImageNames; // The tests replace it.

// Why the settings cannot be changed now, or nothing if no launcher is open.
static std::optional<InstallerTexts::Failure> findOpenLauncher() {
    bool listed = false;
    const auto launchers = findProcesses(launcherImageNames, &listed);
    if (!launchers.empty()) return InstallerTexts::Failure{InstallerTexts::Failure::Reason::Launcher, launcherName(launchers[0].exeName)};
    if (!listed) return InstallerTexts::other("Windows did not tell which programs are open.");
    return {};
}

// Returns why a launcher is still open, or nothing.
static std::optional<InstallerTexts::Failure> closeLaunchers() {
    saveLaunchers();
    for (const auto& launcher : findProcesses(launcherImageNames, nullptr)) {
        HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, launcher.processId);
        if (!process && GetLastError() == ERROR_INVALID_PARAMETER) continue; // It already exited.
        const DWORD error = process && TerminateProcess(process, 1) ? WAIT_TIMEOUT : GetLastError();
        const bool closed = process && WaitForSingleObject(process, error == WAIT_TIMEOUT ? 10000 : 0) == WAIT_OBJECT_0;
        if (process) CloseHandle(process);
        if (!closed) logProblem("Could not close " + toUtf8(launcher.exeName) + " (Windows error " + std::to_string(error) + ")");
    }
    return findOpenLauncher();
}

// A running launcher would write its own copy of the settings back.
static InstallResult changeCfgWithLaunchersClosed(const fs::path& cfgFile, const fs::path& wrapperDir) {
    if (const auto problem = closeLaunchers()) return {false, *problem};
    const auto result = changeCfg(cfgFile, wrapperDir);
    // One that was opened in the meantime can have the old settings.
    if (result.success)
        if (const auto problem = findOpenLauncher()) return {false, *problem};
    if (result.success && wrapperDir.empty()) ReplacedCommand::discard(cfgFile.parent_path());
    return result;
}

static void restartLaunchers() {
    for (auto& cmd : savedLauncherCommands) {
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
    savedLauncherCommands.clear();
}

static void ensurePrelaunchTxtExists() {
    try {
        fs::path f = LauncherSupport::prelaunchFile(getExeDir());
        if (!fs::exists(f)) {
            std::ofstream out(f);
        }
    } catch (...) {}
}

} // namespace InstanceConfig
