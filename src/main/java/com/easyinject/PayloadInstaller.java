package com.easyinject;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Installs the bundled DLLs and support files into a directory shared by every
 * instance. A running game keeps its DLLs locked, so files that already match
 * are used as they are, and a different build goes to a directory of its own.
 */
final class PayloadInstaller {
    static final class Result {
        Path directory;
        final List<Path> installed = new ArrayList<Path>();
        final List<String> errors = new ArrayList<String>();
        /** The files that belong to this version, also those that could not be read or written. */
        final Set<String> expected = new LinkedHashSet<String>();
        private final Map<Path, String> stamps = new HashMap<Path, String>();

        List<Path> dlls() {
            List<Path> dlls = new ArrayList<Path>();
            for (Path path : installed) {
                if (isDll(path.getFileName().toString())) dlls.add(path);
            }
            return dlls;
        }

        List<String> missingDlls() {
            List<String> missing = new ArrayList<String>();
            for (String name : expected) {
                if (isDll(name)) missing.add(name);
            }
            for (Path path : installed) missing.remove(path.getFileName().toString());
            return missing;
        }

        private static boolean isDll(String name) {
            return name.toLowerCase(Locale.ROOT).endsWith(".dll");
        }

        /** Another instance with a different build can replace the files while the game is awaited. */
        boolean isUnchanged() {
            for (Path path : installed) {
                String stamp = stamp(path);
                if (stamp == null || !stamp.equals(stamps.get(path))) return false;
            }
            return true;
        }

        private static String stamp(Path path) {
            try {
                return Files.size(path) + " " + Files.getLastModifiedTime(path);
            } catch (IOException e) {
                return null;
            }
        }
    }

    private PayloadInstaller() {
    }

    static Result install(Path sharedDirectory, Map<String, byte[]> files) {
        Result result = installFiles(sharedDirectory, files);
        for (Path path : result.installed) result.stamps.put(path, Result.stamp(path));
        return result;
    }

    private static Result installFiles(Path sharedDirectory, Map<String, byte[]> files) {
        Result result = new Result();
        try {
            installAll(sharedDirectory, files);
            result.directory = sharedDirectory;
            for (String name : files.keySet()) result.installed.add(sharedDirectory.resolve(name));
            return result;
        } catch (IOException e) {
            result.errors.add("Not using the shared directory: " + e);
        }

        result.directory = sharedDirectory.resolve(buildDirectoryName(files));
        for (Map.Entry<String, byte[]> file : files.entrySet()) {
            Path path = result.directory.resolve(file.getKey());
            try {
                Files.createDirectories(result.directory);
                if (!matches(path, file.getValue())) writeNamedFile(path, file.getValue());
                result.installed.add(path);
            } catch (IOException e) {
                result.errors.add("Failed to extract " + file.getKey() + ": " + e);
            }
        }
        return result;
    }

    // The directory is named after these files, so a program that keeps every new file open, which stops the rename,
    // does not have to stop the installation too.
    private static void writeNamedFile(Path path, byte[] data) throws IOException {
        try {
            ConfigFile.write(path, data);
        } catch (IOException e) {
            Files.write(path, data);
        }
    }

    // All files must end up in one directory: Toolscreen.dll looks for its
    // Vulkan layer manifest beside itself.
    private static void installAll(Path directory, Map<String, byte[]> files) throws IOException {
        Files.createDirectories(directory);
        List<String> outdated = new ArrayList<String>();
        for (Map.Entry<String, byte[]> file : files.entrySet()) {
            if (!matches(directory.resolve(file.getKey()), file.getValue())) outdated.add(file.getKey());
        }
        // Check every file before replacing any, so a locked one does not leave a mix of two builds.
        for (String name : outdated) requireWritable(directory.resolve(name).toFile());
        for (String name : outdated) ConfigFile.write(directory.resolve(name), files.get(name));
    }

    private static boolean matches(Path path, byte[] data) {
        try {
            return Files.isRegularFile(path) && Files.size(path) == data.length
                && Arrays.equals(Files.readAllBytes(path), data);
        } catch (IOException e) {
            return false;
        }
    }

    private static void requireWritable(File file) throws IOException {
        // "rw" would create a missing file.
        if (file.exists()) new RandomAccessFile(file, "rw").close();
    }

    private static String buildDirectoryName(Map<String, byte[]> files) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (Map.Entry<String, byte[]> file : files.entrySet()) {
                digest.update(file.getKey().getBytes(StandardCharsets.UTF_8));
                digest.update(file.getValue());
            }
            StringBuilder name = new StringBuilder();
            byte[] hash = digest.digest();
            for (int i = 0; i < 8; i++) name.append(String.format("%02x", hash[i] & 0xff));
            return name.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
