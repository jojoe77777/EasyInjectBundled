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
static void showMcsrManagedWarning() {
    for (;;) {
        int choice =
            Ui::showDialog(L"MCSR Launcher Detected",
                           L"This instance is managed by MCSR Launcher.\n\nEnable Toolscreen in Edit instance > Tools "
                           L"instead of installing it manually.",
                           Ui::DialogTone::Warning,
                           {{IDYES, L"Toolscreen"}, {IDNO, L"MCSR Ranked"}, {IDCANCEL, L"Close", true}}, IDCANCEL);
        if (choice != IDYES && choice != IDNO)
            return;
        ShellExecuteW(nullptr, L"open",
                      choice == IDYES ? L"https://discord.gg/A2v6bCJg6K" : L"https://discord.mcsrranked.com/", nullptr,
                      nullptr, SW_SHOWNORMAL);
    }
}
static void showModrinthError(const std::exception &e) {
    Ui::showDialog(toWide(g_projectName + " — Installation Failed"),
                   toWide("Modrinth integration failed:\n" + std::string(e.what())), Ui::DialogTone::Error,
                   {{IDOK, L"Exit", true}}, IDOK);
}
// Returns false after telling the user why this folder cannot be installed into.
static bool checkInstance(const fs::path &instanceDir) {
    try {
        if (Modrinth::detect(instanceDir, modrinthDatabases()))
            return true;
    } catch (const std::exception &e) {
        showModrinthError(e);
        return false;
    }
    if (fs::exists(instanceDir / L"instance.cfg"))
        return true;
    if (LauncherSupport::isGdLauncher(instanceDir)) {
        Ui::showDialog(L"GDLauncher Is Not Supported",
                       toWide(g_projectName + " cannot be installed into a GDLauncher instance.\n\nUse an instance in "
                                              "MultiMC, Prism Launcher, ATLauncher or Modrinth instead."),
                       Ui::DialogTone::Warning, {{IDOK, L"OK", true}}, IDOK);
        return false;
    }
    if (fs::exists(instanceDir / L"instance.json"))
        return true;
    Ui::showDialog(toWide(g_projectName + " v" + g_version + " — Setup Required"),
                   toWide("To install " + g_projectName +
                          ":\n\n"
                          "1. Open your instance folder:\n"
                          "   - MultiMC: Right-click instance > Instance Folder\n"
                          "   - Prism: Right-click instance > Folder\n"
                          "   - ATLauncher: Right-click instance > Open Folder\n"
                          "   - Modrinth: Instance options > Open folder\n\n"
                          "2. Drop this EXE into that folder.\n\n"
                          "3. Double-click this EXE in that folder to install."),
                   Ui::DialogTone::Info, {{IDOK, L"OK", true}}, IDOK, true, L"Setup Required", 760);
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
                return InstanceConfig::InstallResult{true, ""};
            } catch (const std::exception &e) {
                return InstanceConfig::InstallResult{false, e.what()};
            }
        });
        return 0;
    } catch (const std::exception &e) {
        showModrinthError(e);
        return 1;
    }
}
