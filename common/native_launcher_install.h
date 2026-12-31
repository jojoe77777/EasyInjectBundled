#pragma once
// Included after the frontend's InstanceConfig and shared success dialog.
static std::vector<fs::path> modrinthDatabases() {
    std::vector<fs::path> paths;
    for (const auto *name : {L"THESEUS_CONFIG_DIR", L"APPDATA", L"LOCALAPPDATA"}) {
        DWORD length = GetEnvironmentVariableW(name, nullptr, 0);
        if (!length)
            continue;
        std::wstring value(length, L'\0');
        DWORD read = GetEnvironmentVariableW(name, value.data(), length);
        if (!read || read >= length)
            continue;
        value.resize(read);
        if (std::wstring(name) == L"THESEUS_CONFIG_DIR")
            paths.push_back(fs::path(value) / L"app.db");
        else
            for (const auto *folder : {L"com.modrinth.theseus", L"ModrinthApp"})
                paths.push_back(fs::path(value) / folder / L"app.db");
    }
    return paths;
}
static InstallerTexts::Failure modrinthFailure(const std::exception &e) {
    if (dynamic_cast<const WrapperCommand::Unsupported *>(&e))
        return InstallerTexts::failureOf(e);
    return {InstallerTexts::Failure::Reason::Modrinth, InstallerTexts::decode(e.what())};
}
// Returns false after telling the user why this folder cannot be installed into.
static bool checkInstance(const fs::path &instanceDir) {
    try {
        if (Modrinth::detect(instanceDir, modrinthDatabases()))
            return true;
    } catch (const std::exception &e) {
        InstallerWindow::show(InstallerTexts::installFailed(brand(), modrinthFailure(e)));
        return false;
    }
    if (fs::exists(instanceDir / L"instance.cfg"))
        return true;
    if (LauncherSupport::isGdLauncher(instanceDir)) {
        InstallerWindow::show(InstallerTexts::gdLauncher(brand()));
        return false;
    }
    if (fs::exists(instanceDir / L"instance.json"))
        return true;
    InstallerWindow::show(InstallerTexts::setup(brand()));
    return false;
}
static InstanceConfig::InstallResult changeModrinth(const Modrinth::Profile &profile, const fs::path &instanceDir, const fs::path &wrapperDir) {
    try {
        std::optional<std::string> path;
        if (!wrapperDir.empty()) {
            Modrinth::checkSandbox(profile);
            path = WrapperInstall::commandPath(wrapperDir, WrapperInstall::Limit::Dollar);
        }
        Modrinth::update(profile, instanceDir, path, InstanceConfig::installerName());
        if (!path)
            ReplacedCommand::discard(instanceDir);
        return {true};
    } catch (const std::exception &e) {
        return {false, modrinthFailure(e)};
    }
}
// Returns false after telling the user why this instance cannot have our wrapper command. Changes nothing.
static bool checkCommand(const fs::path &instanceDir, const fs::path &wrapperDir) {
    std::optional<Modrinth::Profile> profile;
    try {
        profile = Modrinth::detect(instanceDir, modrinthDatabases());
        if (profile) {
            Modrinth::checkSandbox(*profile);
            WrapperInstall::commandPath(wrapperDir, WrapperInstall::Limit::Dollar);
        } else if (fs::exists(instanceDir / L"instance.cfg")) {
            InstanceConfig::installedCfg(instanceDir / L"instance.cfg", wrapperDir);
        } else {
            InstanceConfig::installedJson(instanceDir / L"instance.json", wrapperDir);
        }
        return true;
    } catch (const std::exception &e) {
        InstallerWindow::show(InstallerTexts::installFailed(brand(), profile ? modrinthFailure(e) : InstallerTexts::failureOf(e)));
        return false;
    }
}
// Whether this is an instance of Prism Launcher or MultiMC, for one that passed checkCommand.
[[maybe_unused]] static bool usesInstanceCfg(const fs::path &instanceDir) {
    return fs::exists(instanceDir / L"instance.cfg") && !Modrinth::detect(instanceDir, modrinthDatabases());
}
// Sets the wrapper command of the instance and removes the pre-launch command of older versions. Returns the exit code.
static int installCommand(const fs::path &instanceDir, const fs::path &wrapperDir) {
    const fs::path cfgFile = instanceDir / L"instance.cfg", jsonFile = instanceDir / L"instance.json";
    const auto show = [&](const InstanceConfig::InstallResult &result, const fs::path &file,
                          std::function<InstanceConfig::InstallResult()> uninstall = {}) {
        if (result.success) {
            InstanceConfig::ensurePrelaunchTxtExists();
            showInstallSuccessDialogWithUninstall(file, instanceDir, uninstall);
        } else if (!result.cancelled) {
            InstallerWindow::show(InstallerTexts::installFailed(brand(), result.failure));
        }
        return result.success ? 0 : 1;
    };
    std::optional<Modrinth::Profile> profile;
    try {
        profile = Modrinth::detect(instanceDir, modrinthDatabases());
    } catch (const std::exception &e) {
        return show({false, modrinthFailure(e)}, {});
    }
    if (profile)
        return show(changeModrinth(*profile, instanceDir, wrapperDir), {}, [profile, instanceDir] { return changeModrinth(*profile, instanceDir, {}); });
    if (fs::exists(cfgFile)) {
        const int exitCode = show(InstanceConfig::changeCfgWithLaunchersClosed(cfgFile, wrapperDir), cfgFile);
        InstanceConfig::restartLaunchers();
        return exitCode;
    }
    return show(InstanceConfig::changeJson(jsonFile, wrapperDir), jsonFile);
}
