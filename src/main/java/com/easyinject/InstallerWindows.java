package com.easyinject;

import com.easyinject.InstallerDialog.Answer;
import com.easyinject.InstallerDialog.Icon;
import com.easyinject.InstallerDialog.Kind;

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.util.Locale;

/** All windows of the installer, the updater and the downloader, with their texts. */
final class InstallerWindows {
    static final String DISCORD_URL = "https://discord.gg/A2v6bCJg6K";
    private static final String MCSR_RANKED_DISCORD_URL = "https://discord.mcsrranked.com/";

    /** Why an installation failed. */
    static final class Failure {
        private enum Kind { FILE, LAUNCHER, MODRINTH, SANDBOX, WRAPPER_SCRIPT, SPACE_IN_PATH, DOLLAR_IN_PATH, OTHER }

        // CopyFile reports a full disk with the same exception as a file that is in use.
        private static final long FULL_DISK = 100L * 1024 * 1024;

        private final Kind kind;
        private final String value;

        private Failure(Kind kind, String value) {
            this.kind = kind;
            this.value = value;
        }

        /** The file is the one that was read or replaced. */
        static Failure of(Throwable e, File file) {
            boolean inUse = e.getClass() == FileSystemException.class && ((FileSystemException) e).getReason() != null
                && file.getAbsoluteFile().getParentFile().getUsableSpace() > FULL_DISK;
            return inUse || e instanceof AccessDeniedException ? new Failure(Kind.FILE, file.getAbsolutePath()) : other(reason(e));
        }

        static Failure launcherStillOpen(String launcher) {
            return new Failure(Kind.LAUNCHER, launcher);
        }

        static Failure modrinth(String reason) {
            return new Failure(Kind.MODRINTH, reason);
        }

        /** Modrinth App would run the instance in a sandbox. */
        static Failure sandbox() {
            return new Failure(Kind.SANDBOX, null);
        }

        static Failure wrapperScript() {
            return new Failure(Kind.WRAPPER_SCRIPT, null);
        }

        static Failure spaceInPath(File folder) {
            return new Failure(Kind.SPACE_IN_PATH, folder.getAbsolutePath());
        }

        static Failure dollarInPath(File folder) {
            return new Failure(Kind.DOLLAR_IN_PATH, folder.getAbsolutePath());
        }

        static Failure other(String reason) {
            return new Failure(Kind.OTHER, reason);
        }
    }

    private final String brand;
    private final String version;

    InstallerWindows(String brand, String version) {
        this.brand = brand;
        this.version = version;
    }

    private InstallerDialog window(Icon icon, String title) {
        return new InstallerDialog(brand + " " + version, icon, title);
    }

    InstallerDialog installed(File instance) {
        return window(Icon.OK, "Installation completed")
            .text("", name(instance), " now has " + brand + " " + version)
            .shortPath(instance.getAbsolutePath())
            .link("Uninstall", Answer.UNINSTALL)
            .button(Kind.GO, "Done", Answer.OK);
    }

    InstallerDialog setup() {
        return window(Icon.FOLDER, "Move this file into your instance folder")
            .text("Right-click the instance in your launcher and choose the entry below. "
                + "Put this file into the folder that opens, then double-click it.")
            .pairs(
                new String[] { "Prism Launcher:", "Folder", "MultiMC:", "Instance Folder" },
                new String[] { "ATLauncher:", "Open Folder", "Modrinth App:", "\u22ee Open folder" })
            .button(Kind.GO, "Close", Answer.OK);
    }

    InstallerDialog atLauncher(boolean installing) {
        String action = installing ? "Install" : "Uninstall";
        return window(Icon.INFO, "Close ATLauncher first")
            .text(brand + " can\u2019t change this instance while ATLauncher is open. Close it, then click " + action + ".")
            .button(Kind.GO, action, Answer.OK)
            .button(Kind.PLAIN, "Cancel", Answer.CANCEL);
    }

    InstallerDialog mcsrLauncher() {
        return window(Icon.INFO, "Turn on " + brand + " in MCSR Launcher")
            .text("When using MCSR Launcher, " + brand + " installation is handled by the launcher. "
                + "Go to Edit instance > Tools and tick " + brand + ".")
            .link(brand + " Discord", DISCORD_URL)
            .link("MCSR Ranked Discord", MCSR_RANKED_DISCORD_URL)
            .button(Kind.GO, "Close", Answer.OK);
    }

    InstallerDialog gdLauncher() {
        return window(Icon.INFO, "GDLauncher is not supported")
            .text("Use an instance in Prism Launcher, MultiMC, ATLauncher or Modrinth App.")
            .button(Kind.GO, "Close", Answer.OK);
    }

    InstallerDialog failed(Failure failure) {
        return failed(brand + " could not be installed", failure);
    }

    InstallerDialog uninstallFailed(Failure failure) {
        return failed(brand + " could not be uninstalled", failure);
    }

    private InstallerDialog failed(String title, Failure failure) {
        InstallerDialog window = window(Icon.BAD, title);
        switch (failure.kind) {
            case FILE:
                window.text("Access to ", new File(failure.value).getName(), " was denied. Close the program that is currently "
                    + "using it (or restart your pc), then try again.").path(failure.value);
                break;
            case LAUNCHER:
                window.text(failure.value + " did not close. Close the launcher, then try the " + brand + " installation again.");
                break;
            case MODRINTH:
                window.text(brand + " could not read this instance from Modrinth App.").detail(shorten(failure.value));
                break;
            case SANDBOX:
                window.text("Modrinth App runs this instance in a sandbox, and " + brand
                    + " can\u2019t load there. Turn off sandboxing for this instance, then try again.");
                break;
            case WRAPPER_SCRIPT:
                window.text("The wrapper command in ATLauncher contains %\"command\"%, and " + brand
                    + " can\u2019t be combined with it. Remove that command, then try again.");
                break;
            case SPACE_IN_PATH:
                window.text("ATLauncher can\u2019t use the folder of " + brand + ", because its path has a space:").path(failure.value);
                break;
            case DOLLAR_IN_PATH:
                window.text("The launcher can\u2019t use the folder of " + brand + ", because its path has a $:").path(failure.value);
                break;
            default:
                window.text(wentWrong(failure.value));
        }
        return window.button(Kind.GO, "Close", Answer.OK);
    }

    private static String wentWrong(String reason) {
        return "Something went wrong: " + shorten(reason);
    }

    InstallerDialog defender(String folder) {
        return window(Icon.SHIELD, "Allow " + brand + " in Windows Defender")
            .text(brand + " loads its own DLLs into Minecraft, but antivirus programs treat this as suspicious behaviour. "
                + "To prevent Windows Defender from deleting your " + brand + " files, click \"Add exclusions\", "
                + "then allow the administrator prompt that pops up.")
            .rows(new String[] { "Folder", folder })
            .link("Exit", Answer.CANCEL)
            .button(Kind.GO, "Add exclusions", Answer.OK)
            .button(Kind.PLAIN, "Skip", Answer.SKIP);
    }

    InstallerDialog defenderManual(String folder, Runnable openWindowsSecurity) {
        return window(Icon.SHIELD, "Add the exclusions yourself")
            .text(brand + " could not add the exclusions. In Windows Security, go to Virus & threat protection > Manage settings > "
                + "Add or remove exclusions, and add this entry:")
            .rows(new String[] { "Folder", folder })
            .small("On a work or school PC, only your administrator may be able to do this.")
            .link("Skip", Answer.SKIP)
            .link("Exit", Answer.CANCEL)
            .button(Kind.PLAIN, "Open Windows Security", openWindowsSecurity)
            .button(Kind.PLAIN, "Try again", Answer.RETRY)
            .button(Kind.GO, "I\u2019ve added them", Answer.OK);
    }

    InstallerDialog defenderSkip() {
        return window(Icon.SHIELD, "Continue without the exclusions?")
            .text("Windows Defender may randomly delete " + brand + "'s files in the future. "
                + "If that happens, run this installer again and add the exclusions.")
            .button(Kind.GO, "Continue", Answer.OK)
            .button(Kind.PLAIN, "Go back", Answer.CANCEL);
    }

    InstallerDialog defenderUnknown() {
        return window(Icon.SHIELD, "Could not check the exclusions")
            .text(brand + " was unable to verify if the Windows Defender exclusions were added correctly. "
                + "We recommend checking to make sure the exclusion was added.")
            .button(Kind.GO, "Continue", Answer.OK);
    }

    InstallerDialog uninstallQuestion(File instance) {
        return window(Icon.BIN, "Uninstall " + brand + " from this instance?")
            .text(brand + " will be removed from ", name(instance))
            .button(Kind.DELETE, "Uninstall", Answer.UNINSTALL)
            .button(Kind.PLAIN, "Cancel", Answer.CANCEL);
    }

    InstallerDialog uninstalled(File instance) {
        return window(Icon.OK, brand + " is uninstalled")
            .text("", name(instance), " no longer has " + brand)
            .button(Kind.GO, "Done", Answer.OK);
    }

    /** The windows of the updater are on top, because the launcher is in front when they open. */
    InstallerDialog update(String newVersion, boolean lastUpdateFailed, String releasesUrl) {
        InstallerDialog window = window(Icon.DOWN, brand + " " + newVersion + " is available")
            .text("Update from " + version + " to " + newVersion + "?");
        if (lastUpdateFailed) {
            window.small("The last update could not replace the old file. Restart your launcher before you update.");
        }
        if (releasesUrl != null) window.link("Release notes", releasesUrl);
        return window.button(Kind.PLAIN, "Not now", Answer.CANCEL).button(Kind.GO, "Update", Answer.OK).onTop();
    }

    InstallerDialog downloading(String newVersion, long size) {
        return window(Icon.DOWN, "Downloading " + brand + " " + newVersion).progress(amount(0, size)).onTop();
    }

    InstallerDialog restart() {
        return window(Icon.AGAIN, "Start the instance again")
            .text(brand + " stopped this launch so it can finish the update. Close this window, then click Play in your launcher.")
            .button(Kind.GO, "OK", Answer.OK)
            .onTop();
    }

    InstallerDialog updateFailed(String reason) {
        return window(Icon.BAD, "The update did not work")
            .text(sentence(shorten(reason)) + " The game starts with version " + version + ".")
            .button(Kind.GO, "OK", Answer.OK)
            .onTop();
    }

    InstallerDialog downloadingInstaller(File target) {
        return window(Icon.DOWN, "Downloading " + brand)
            .progress(null)
            .small("Saving to:")
            .path(target.getAbsolutePath())
            .onTop();
    }

    InstallerDialog downloaded(File target) {
        return window(Icon.OK, brand + " is downloaded")
            .text("This file only downloads the installer. To install " + brand + ", open the new file, "
                + "after moving it into your instance folder:")
            .path(target.getAbsolutePath())
            .button(Kind.GO, "Close", Answer.OK);
    }

    InstallerDialog downloadFailed(String reason) {
        return window(Icon.BAD, "The download did not work")
            .text(wentWrong(reason))
            .button(Kind.GO, "Close", Answer.OK);
    }

    InstallerDialog unsupportedSystem() {
        return window(Icon.INFO, brand + " does not run on this system")
            .text(brand + " is only supported on Windows and macOS, not Linux. For Linux, we recommend using Waywall.")
            .button(Kind.GO, "Join Discord", Answer.OK)
            .button(Kind.PLAIN, "Close", Answer.CANCEL);
    }

    private static String name(File instance) {
        return instance.getName().isEmpty() ? instance.getPath() : instance.getName();
    }

    /** The total is not positive if it is unknown. */
    static String amount(long read, long total) {
        return total > 0 ? megabytes(read) + " of " + megabytes(total) : megabytes(read);
    }

    private static String megabytes(long bytes) {
        return String.format(Locale.ROOT, "%.1f MB", bytes / (1024.0 * 1024.0));
    }

    static String sentence(String text) {
        return text.matches("(?s).*[.!?]") ? text : text + ".";
    }

    /** A server can answer with a whole web page. */
    private static String shorten(String reason) {
        String line = reason.replaceAll("\\s+", " ").trim();
        return line.length() > 400 ? line.substring(0, 400) + "\u2026" : line;
    }

    /** Our own exceptions have a sentence. Those of Java are often only the name of a file or a server. */
    static String reason(Throwable e) {
        String message = e.getMessage();
        if (message == null || message.trim().isEmpty()) return e.getClass().getSimpleName();
        boolean sentence = e.getClass() == IOException.class || e.getClass() == IllegalArgumentException.class
            || e instanceof FileSystemException && ((FileSystemException) e).getReason() != null;
        return sentence ? message : e.getClass().getSimpleName() + ": " + message;
    }
}
