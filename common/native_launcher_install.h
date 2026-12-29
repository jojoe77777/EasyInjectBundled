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
static std::optional<int> installModrinth(const fs::path &instanceDir, const fs::path &stableExe) {
    try {
        auto profile = Modrinth::detect(instanceDir, modrinthDatabases());
        if (!profile)
            return {};
        // Modrinth's app directory can be moved, so avoid an absolute path where the app allows it.
        const std::string exe = Modrinth::expandsHookVariables(*profile)
                                    ? "$INST_DIR/" + stableExe.lexically_relative(instanceDir).generic_u8string()
                                    : stableExe.u8string();
        Modrinth::update(*profile, "\"" + exe + "\" --prelaunch");
        InstanceConfig::ensurePrelaunchTxtExists();
        showInstallSuccessDialogWithUninstall({}, instanceDir, [profile] {
            try {
                Modrinth::update(*profile, std::nullopt);
                return InstanceConfig::InstallResult{true};
            } catch (const std::exception &e) {
                return InstanceConfig::InstallResult{false, modrinthFailure(e)};
            }
        });
        return 0;
    } catch (const std::exception &e) {
        InstallerWindow::show(InstallerTexts::installFailed(brand(), modrinthFailure(e)));
        return 1;
    }
}
