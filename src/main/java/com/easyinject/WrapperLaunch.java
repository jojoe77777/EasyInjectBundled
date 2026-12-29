package com.easyinject;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * What toolscreen-wrapper.exe runs before the game starts, with --before-launch: prelaunch.txt and the search for an update.
 * The wrapper installs the update and then starts the game.
 */
final class WrapperLaunch {
    static final int CONTINUE = 0;
    static final int UPDATE_READY = 20;
    static final int PRELAUNCH_FAILED = 21;

    // Modrinth App stops a launch after 120 seconds. That includes prelaunch.txt.
    private static final long MODRINTH_LIMIT_MS = 90_000;
    // Less is not enough for a question and a download.
    private static final long SHORTEST_UPDATE_MS = 20_000;

    private WrapperLaunch() {
    }

    /**
     * @param wrapperId the process ID of the wrapper. Without a valid one, that of this program is used.
     * @param start System.nanoTime() at the start of this program
     * @param log writes a line to injector.log
     */
    static int run(String brand, String version, File jar, File instance, String wrapperId, long start, Consumer<String> log) {
        if (!Main.runPrelaunchTxt(Main.findPrelaunchTxt(instance, instance))) {
            log.accept("[" + brand + "] A line in prelaunch.txt failed, so the game does not start");
            return PRELAUNCH_FAILED;
        }

        File folder = WrapperFiles.folder(jar);
        if ("1".equals(System.getenv("TOOLSCREEN_NO_UPDATE")) || new File(folder, "no-update-check").exists()) {
            log.accept("[Updater] The search for updates is turned off");
            return CONTINUE;
        }
        long limitMs = isModrinth(instance) ? MODRINTH_LIMIT_MS - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) : 0;
        if (isModrinth(instance) && limitMs < SHORTEST_UPDATE_MS) {
            log.accept("[Updater] Skipped, because prelaunch.txt took too long for Modrinth App");
            return CONTINUE;
        }
        try {
            String id = WrapperFiles.isProcessId(wrapperId) ? wrapperId : String.valueOf(ProcessUtils.getCurrentProcessId());
            File update = WrapperFiles.updateFolder(WrapperFiles.launchFolder(folder, id));
            File temporary = new File(update, "download.tmp");
            if (!Updater.downloadUpdate(brand, version, jar.getName(), temporary, null, limitMs,
                    message -> log.accept("[Updater] " + message))) {
                return CONTINUE;
            }
            ConfigFile.replaceFile(temporary.toPath(), new File(update, jar.getName()).toPath());
            return UPDATE_READY;
        } catch (IOException | RuntimeException | LinkageError e) {
            log.accept("[Updater] Skipped due to error: " + e);
            return CONTINUE;
        }
    }

    /** The launcher says where the instance is. Else it is the one of the folder that the game starts in. */
    static File instanceFolder(String fromLauncher, File workingDir) {
        File folder = fromLauncher == null || fromLauncher.trim().isEmpty() ? null : new File(fromLauncher.trim());
        return folder != null && folder.isDirectory() ? folder : Main.instanceRootFor(workingDir);
    }

    static boolean isModrinth(File instance) {
        File parent = instance.getAbsoluteFile().getParentFile();
        return parent != null && parent.getName().equals("profiles") && !new File(instance, "instance.cfg").exists()
            && !new File(instance, "instance.json").exists();
    }
}
