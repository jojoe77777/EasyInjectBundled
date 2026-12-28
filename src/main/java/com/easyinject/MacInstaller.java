package com.easyinject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.stream.Stream;

/**
 * macOS: the JAR contains Toolscreen.app, which is the installer there, and starts it for its own folder. So both do
 * exactly the same. The app is for Apple Silicon and Intel, whatever Java this is.
 */
final class MacInstaller {
    private static final String PACKAGE = "/macos/Toolscreen-macos.zip";

    private MacInstaller() {}

    static boolean isMac() {
        return isMac(System.getProperty("os.name"));
    }

    static boolean isMac(String osName) {
        return osName != null && osName.toLowerCase(java.util.Locale.ROOT).startsWith("mac");
    }

    /** Returns the exit code. The app shows its own errors, so this throws only when it could not start. */
    static int run(File jarFolder) throws IOException, InterruptedException {
        Path folder = Files.createTempDirectory("toolscreen-installer");
        try {
            Path app = unpack(folder);
            return new ProcessBuilder(app.resolve("Contents/MacOS/Toolscreen").toString(), "--instance", jarFolder.getAbsolutePath())
                .inheritIO().start().waitFor();
        } finally {
            delete(folder);
        }
    }

    private static Path unpack(Path folder) throws IOException, InterruptedException {
        Path archive = folder.resolve("package.zip");
        try (InputStream in = MacInstaller.class.getResourceAsStream(PACKAGE)) {
            if (in == null) {
                throw new IOException("This JAR was built without the macOS version.");
            }
            Files.copy(in, archive, StandardCopyOption.REPLACE_EXISTING);
        }
        Path unpacked = folder.resolve("unpacked");
        // Unlike java.util.zip, ditto keeps the permissions that the signature and the programs need.
        int exit = new ProcessBuilder("/usr/bin/ditto", "-x", "-k", archive.toString(), unpacked.toString()).inheritIO().start().waitFor();
        if (exit != 0) {
            throw new IOException("The macOS files could not be unpacked (" + exit + "). Is there enough free space?");
        }
        try (Stream<Path> entries = Files.list(unpacked)) {
            return entries.map(entry -> entry.resolve("Toolscreen.app")).filter(Files::isDirectory).findFirst()
                .orElseThrow(() -> new IOException("The macOS files are incomplete. Download the JAR again."));
        }
    }

    private static void delete(Path folder) {
        try (Stream<Path> paths = Files.walk(folder)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        } catch (IOException | java.io.UncheckedIOException ignored) {
            // macOS empties its temporary folder itself.
        }
    }
}
