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

    /** The action is the label of the button that continues: Install or Uninstall. */
    static boolean ensureClosedInteractive(String action) {
        while (isRunning()) {
            if (promptCloseDialog(action) != javax.swing.JOptionPane.OK_OPTION) {
                return false;
            }
        }
        return true;
    }

    private static int promptCloseDialog(String action) {
        try {
            Main.applyDarkTheme();

            javax.swing.JPanel panel = new javax.swing.JPanel();
            panel.setLayout(new javax.swing.BoxLayout(panel, javax.swing.BoxLayout.Y_AXIS));
            panel.setBorder(javax.swing.BorderFactory.createEmptyBorder(6, 2, 2, 2));
            panel.setBackground(new java.awt.Color(43, 43, 43));

            javax.swing.JLabel header = new javax.swing.JLabel("ATLauncher Is Running");
            header.setForeground(new java.awt.Color(255, 167, 38));
            header.setFont(new java.awt.Font("Segoe UI", java.awt.Font.BOLD, 14));
            header.setAlignmentX(java.awt.Component.LEFT_ALIGNMENT);

            javax.swing.JLabel subtext = new javax.swing.JLabel(
                "<html><body style='color:#ccc; text-align:left;'>"
                    + "ATLauncher must be closed before this instance config can be edited.<br/><br/>"
                    + "Close ATLauncher, then click <b>" + action + "</b>."
                    + "</body></html>");
            subtext.setAlignmentX(java.awt.Component.LEFT_ALIGNMENT);

            panel.add(header);
            panel.add(javax.swing.Box.createVerticalStrut(8));
            panel.add(subtext);

            Object[] options = new Object[] { action, "Cancel" };

            return javax.swing.JOptionPane.showOptionDialog(
                null,
                panel,
                "ATLauncher Running",
                javax.swing.JOptionPane.OK_CANCEL_OPTION,
                javax.swing.JOptionPane.PLAIN_MESSAGE,
                null,
                options,
                options[0]
            );
        } catch (Exception e) {
            System.out.println("ATLauncher is running. Close it, then re-run the installer.");
            return javax.swing.JOptionPane.CANCEL_OPTION;
        }
    }
}
