package com.easyinject;

import java.util.List;

final class AtLauncherSupport {

    private static final java.util.regex.Pattern AT_LAUNCHER_MAIN_CLASS =
        java.util.regex.Pattern.compile("(?:^|[\\s=])com\\.atlauncher\\.App(?:$|\\s)");

    private static final java.util.regex.Pattern AT_LAUNCHER_JAR = java.util.regex.Pattern.compile(
        "(?i)(?:^|\\s)-jar\\s+(?:\"(?:[^\"]*[\\\\/])?ATLauncher\\.jar\"|(?:[^\\s\"]*[\\\\/])?ATLauncher\\.jar)(?:$|\\s)");

    private AtLauncherSupport() {}

    static boolean isAtLauncherCommand(String command) {
        return command != null
            && (AT_LAUNCHER_MAIN_CLASS.matcher(command).find() || AT_LAUNCHER_JAR.matcher(command).find());
    }

    static boolean isRunning() {
        try {
            List<ProcessUtils.ProcessInfo> javaProcs = ProcessUtils.findProcessesByImageNames(
                "javaw.exe",
                "java.exe"
            );
            for (ProcessUtils.ProcessInfo proc : javaProcs) {
                if (isAtLauncherCommand(ProcessUtils.getProcessCommandLine(proc.processId))) {
                    return true;
                }
            }
        } catch (Exception e) {
            // Best-effort capture only.
            System.err.println("AtLauncherSupport.isRunning: process enumeration failed: " + e);
        }
        return false;
    }

    static boolean ensureClosedInteractive(InstallerWindows windows, boolean installing) {
        while (isRunning()) {
            if (windows.atLauncher(installing).show() != InstallerDialog.Answer.OK) {
                return false;
            }
        }
        return true;
    }
}
