package com.easyinject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * The wrapper command of the player that an installation replaces with ours, so that the uninstallation can put it back. It is
 * in a file in the folder of the instance. Keep in step with common/replaced_command.h.
 */
final class ReplacedCommand {
    /** Without ours, or null if the launcher does not use one of the instance. */
    private final String own;
    /** Ours alone. What it replaced is in the file already. */
    private final boolean isOurs;

    ReplacedCommand(String own, boolean isOurs) {
        this.own = own;
        this.isOurs = isOurs;
    }

    private static File file(File instanceDir) {
        return new File(instanceDir, "wrapper-command.before-toolscreen");
    }

    boolean isOurs() {
        return isOurs;
    }

    String own() {
        return own;
    }

    /** Null if there is none. */
    static String read(File instanceDir) {
        try {
            return new String(Files.readAllBytes(file(instanceDir).toPath()), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    static void remove(File instanceDir) {
        //noinspection ResultOfMethodCallIgnored
        file(instanceDir).delete();
    }

    void save(File instanceDir) throws IOException {
        if (isOurs) return;
        if (own != null) ConfigFile.write(file(instanceDir).toPath(), own);
        else remove(instanceDir);
    }
}
