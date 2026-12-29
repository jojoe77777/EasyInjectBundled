#pragma once
// Included after InstanceConfig; shared by compatibility, reduced and lite frontends.
static void showInstallSuccessDialogWithUninstall(const fs::path &instanceCfg, const fs::path &instanceDir,
                                                  std::function<InstanceConfig::InstallResult()> uninstall = {}) {
    while (InstallerWindow::show(InstallerTexts::installed(brand(), instanceDir)) == InstallerTexts::Uninstall) {
        if (InstallerWindow::show(InstallerTexts::confirmUninstall(brand(), instanceDir)) != InstallerTexts::Uninstall)
            continue;

        InstanceConfig::InstallResult result;
        if (uninstall) {
            result = uninstall();
        } else if (iequals(instanceCfg.extension().string(), ".json")) {
            result = InstanceConfig::installPreLaunchCommandJson(instanceCfg, "");
        } else {
            result = InstanceConfig::updateCfgWithLaunchersClosed(instanceCfg, "");
        }

        if (result.success) {
            InstallerWindow::show(InstallerTexts::uninstalled(brand(), instanceDir));
            return;
        }
        if (!result.cancelled)
            InstallerWindow::show(InstallerTexts::uninstallFailed(brand(), result.failure));
    }
}
