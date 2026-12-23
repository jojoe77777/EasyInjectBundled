package com.easyinject;

import com.sun.jna.NativeLibrary;
import java.nio.file.*;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import static org.junit.jupiter.api.Assertions.*;

class PayloadInstallerTest {
    @TempDir Path temp;

    private static Map<String, byte[]> payload(byte[] dll) {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put("layer.json", new byte[]{'{', '}'});
        files.put("payload.dll", dll);
        return files;
    }

    private static void assertInstalled(PayloadInstaller.Result result, Path directory, Map<String, byte[]> files) throws Exception {
        assertEquals(directory, result.directory);
        assertEquals(files.size(), result.installed.size(), result.errors.toString());
        for (Path path : result.installed) {
            assertEquals(directory, path.getParent());
            assertArrayEquals(files.get(path.getFileName().toString()), Files.readAllBytes(path));
        }
    }

    @Test void installsAndReplacesInTheSharedDirectory() throws Exception {
        Path shared = temp.resolve("日本語 dlls");
        assertInstalled(PayloadInstaller.install(shared, payload(new byte[]{1, 2})), shared, payload(new byte[]{1, 2}));
        PayloadInstaller.Result updated = PayloadInstaller.install(shared, payload(new byte[]{3, 4}));
        assertInstalled(updated, shared, payload(new byte[]{3, 4}));
        assertTrue(updated.errors.isEmpty(), updated.errors.toString());
        try (java.util.stream.Stream<Path> paths = Files.list(shared)) { assertEquals(2, paths.count()); }
    }

    private static void close(java.io.Closeable file) {
        try {
            file.close();
        } catch (java.io.IOException ignored) {
        }
    }

    /** Opens every new file for a moment, as a virus scanner does. FileInputStream does not let others rename it. */
    @Test @EnabledOnOs(OS.WINDOWS) void waitsForAProgramThatReadsNewFiles() throws Exception {
        Path shared = installWhileNewFilesAreRead(200);
        assertEquals(temp.resolve("dlls200"), shared);
    }

    @Test @EnabledOnOs(OS.WINDOWS) void installsWhileAProgramKeepsNewFilesOpen() throws Exception {
        Path named = installWhileNewFilesAreRead(8000);
        assertEquals(temp.resolve("dlls8000"), named.getParent());
    }

    private Path installWhileNewFilesAreRead(int holdMs) throws Exception {
        Path shared = Files.createDirectories(temp.resolve("dlls" + holdMs));
        java.util.concurrent.atomic.AtomicInteger held = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean done = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.CountDownLatch scanning = new java.util.concurrent.CountDownLatch(1);
        Thread scanner = new Thread(() -> {
            Map<Path, java.io.FileInputStream> open = new java.util.HashMap<Path, java.io.FileInputStream>();
            Map<Path, Long> closeAt = new java.util.HashMap<Path, Long>();
            java.util.Set<Path> seen = new java.util.HashSet<Path>();
            while (!done.get()) {
                try (java.util.stream.Stream<Path> paths = Files.walk(shared)) {
                    for (Path path : (Iterable<Path>) paths.filter(p -> p.toString().endsWith(".tmp"))::iterator) {
                        if (!seen.add(path)) continue;
                        open.put(path, new java.io.FileInputStream(path.toFile()));
                        closeAt.put(path, System.currentTimeMillis() + holdMs);
                        held.incrementAndGet();
                    }
                } catch (Exception ignored) { // renamed in the meantime
                }
                for (Path path : new java.util.ArrayList<Path>(open.keySet())) {
                    if (System.currentTimeMillis() >= closeAt.get(path)) close(open.remove(path));
                }
                scanning.countDown();
            }
            for (java.io.FileInputStream in : open.values()) close(in);
        });
        scanner.start();
        try {
            scanning.await();
            Map<String, byte[]> files = payload(new byte[8 << 20]);
            PayloadInstaller.Result result = PayloadInstaller.install(shared, files);
            // On a busy PC the files can be in place before the scanner thread gets to run.
            for (int i = 0; i < 20 && held.get() == 0; i++) {
                for (Path path : result.installed) Files.delete(path);
                result = PayloadInstaller.install(shared, files);
            }
            assertInstalled(result, result.directory, files);
            assertTrue(held.get() > 0);
            return result.directory;
        } finally {
            done.set(true);
            scanner.join();
        }
    }

    @Test @EnabledOnOs(OS.WINDOWS) void worksWhileAnotherProcessHasTheDllLoaded() throws Exception {
        byte[] loaded = Files.readAllBytes(Paths.get(System.getenv("SystemRoot"), "System32", "version.dll"));
        byte[] newer = java.util.Arrays.copyOf(loaded, loaded.length + 1);
        Path shared = temp.resolve("dlls");
        PayloadInstaller.install(shared, payload(loaded));
        NativeLibrary library = NativeLibrary.getInstance(shared.resolve("payload.dll").toString());
        try {
            assertInstalled(PayloadInstaller.install(shared, payload(loaded)), shared, payload(loaded));

            PayloadInstaller.Result other = PayloadInstaller.install(shared, payload(newer));
            assertNotEquals(shared, other.directory);
            assertInstalled(other, other.directory, payload(newer));
            assertArrayEquals(loaded, Files.readAllBytes(shared.resolve("payload.dll")));
            assertEquals(other.directory, PayloadInstaller.install(shared, payload(newer)).directory);
        } finally {
            library.dispose();
        }
    }

    @Test
    void filesReplacedDuringTheWaitAndMissingDllsAreNoticed() throws Exception {
        java.util.Map<String, byte[]> files = new java.util.LinkedHashMap<String, byte[]>();
        files.put("liblogger_x64.dll", new byte[] {1});
        files.put("layer.json", new byte[] {2});
        PayloadInstaller.Result result = PayloadInstaller.install(temp.resolve("dlls"), files);
        assertTrue(result.isUnchanged());
        result.expected.addAll(files.keySet());
        assertEquals(java.util.Collections.emptyList(), result.missingDlls());
        result.expected.add("Toolscreen.dll");
        assertEquals(java.util.Collections.singletonList("Toolscreen.dll"), result.missingDlls());
        assertEquals(1, result.dlls().size());

        Path logger = result.dlls().get(0);
        java.nio.file.attribute.FileTime time = Files.getLastModifiedTime(logger);
        Files.write(logger, new byte[] {3});
        Files.setLastModifiedTime(logger, java.nio.file.attribute.FileTime.fromMillis(time.toMillis() + 1000));
        assertFalse(result.isUnchanged());
        assertTrue(PayloadInstaller.install(temp.resolve("dlls"), files).isUnchanged());
        assertArrayEquals(new byte[] {1}, Files.readAllBytes(logger));
        Files.delete(logger);
        assertFalse(result.isUnchanged());
    }
}
