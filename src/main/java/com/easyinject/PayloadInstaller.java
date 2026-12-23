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
import java.util.List;
import java.util.Map;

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
    }

    private PayloadInstaller() {
    }

    static Result install(Path sharedDirectory, Map<String, byte[]> files) {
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
