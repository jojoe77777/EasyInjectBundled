package com.easyinject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;

final class ConfigFile {
    static void writeLines(Path path, List<String> lines) throws IOException {
        StringBuilder text = new StringBuilder();
        for (String line : lines) text.append(line).append(System.lineSeparator());
        write(path, text.toString());
    }

    static void write(Path path, String text) throws IOException {
        write(path, text.getBytes(StandardCharsets.UTF_8));
    }

    static void write(Path path, byte[] data) throws IOException {
        Path temporary = Files.createTempFile(path.toAbsolutePath().getParent(), ".easyinject-", ".tmp");
        try {
            Files.write(temporary, data);
            replaceFile(temporary, path);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    // Virus scanners and indexers open a new file for a moment, and Windows does not rename an open file.
    private static void replaceFile(Path from, Path to) throws IOException {
        for (int attempt = 0; ; attempt++) {
            try {
                Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                return;
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (FileSystemException e) {
                if (attempt == 20) throw e;
                try {
                    Thread.sleep(50);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
    }
}
