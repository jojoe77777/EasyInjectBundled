package com.easyinject;

final class OsCheck {

    private OsCheck() {}

    static boolean isWindows() {
        String os = System.getProperty("os.name");
        return os != null && os.toLowerCase().startsWith("windows");
    }

    static void requireWindowsOrExit(InstallerWindows windows) {
        if (isWindows()) {
            return;
        }
        if (windows.unsupportedSystem().show() == InstallerDialog.Answer.OK) {
            InstallerDialog.openUrl(InstallerWindows.DISCORD_URL);
        }
        System.exit(1);
    }
}
