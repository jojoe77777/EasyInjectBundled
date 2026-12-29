package com.easyinject;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import static org.junit.jupiter.api.Assertions.*;

class InstallerIoTest {
    @TempDir Path temp;

    @Test @EnabledOnOs(OS.WINDOWS) void copyWaitsForAnotherProcessToReleaseTheJar() throws Exception {
        Path from = Files.write(temp.resolve("new.jar"), new byte[]{2}), to = Files.write(temp.resolve("old.jar"), new byte[]{1});
        java.io.RandomAccessFile lock = new java.io.RandomAccessFile(to.toFile(), "r");
        Thread release = new Thread(() -> {
            try { Thread.sleep(700); lock.close(); } catch (Exception ignored) { }
        });
        release.start();
        Main.copyWithRetry(from, to);
        release.join();
        assertArrayEquals(new byte[]{2}, Files.readAllBytes(to));
    }

    @Test void malformedJsonIsRejected() {
        for (String value : Arrays.asList("[]", "null", "{", "{\"launcher\":null}", "{\"launcher\":[]}", "{\"launcher\":{},}", "{} junk"))
            assertThrows(RuntimeException.class, () -> InstanceJson.parse(value), value);
        assertThrows(RuntimeException.class, () -> InstanceJson.install(
            InstanceJson.parse("{\"launcher\":{\"preLaunchCommand\":123}}"), null, "a", "Toolscreen"));
    }

    @Test void configWritesUnicodeAndLeavesOriginalOnFailure() throws Exception {
        Path path = temp.resolve("配置 with spaces.cfg");
        ConfigFile.writeLines(path, Arrays.asList("[General]", "name=日本語"));
        assertEquals(Arrays.asList("[General]", "name=日本語"), Files.readAllLines(path, StandardCharsets.UTF_8));
        Path directory = temp.resolve("directory.cfg");
        Files.createDirectory(directory);
        Files.write(directory.resolve("sentinel"), new byte[]{1});
        assertThrows(Exception.class, () -> ConfigFile.write(directory, "replacement"));
        assertTrue(Files.exists(directory.resolve("sentinel")));
        try (java.util.stream.Stream<Path> paths = Files.list(temp)) {
            assertEquals(0, paths.filter(p -> p.getFileName().toString().startsWith(".easyinject-")).count());
        }
    }

    @Test @EnabledOnOs(OS.WINDOWS) void processCaptureDrainsPipeAndReturnsExitCode() {
        ProcessCapture.Result result = ProcessCapture.run(new String[]{"cmd.exe", "/d", "/c", "for /L %i in (1,1,5000) do @echo capture-output"}, 30000);
        assertEquals(0, result.exitCode, result.output);
        assertTrue(result.output.length() > 60000);
        assertEquals(7, ProcessCapture.run(new String[]{"cmd.exe", "/d", "/c", "echo failure & exit /b 7"}, 30000).exitCode);
    }

    @Test @EnabledOnOs(OS.WINDOWS) void downloaderKeepsTheInstalledJarWhileAFileIsLocked() throws Exception {
        Path download = temp.resolve("Toolscreen.jar.download");
        Path installed = temp.resolve("Toolscreen.jar");
        Files.write(download, "new".getBytes(StandardCharsets.UTF_8));
        Files.write(installed, "old".getBytes(StandardCharsets.UTF_8));
        java.io.RandomAccessFile lock = new java.io.RandomAccessFile(download.toFile(), "r");
        boolean[] keptWhileLocked = new boolean[1];
        Thread unlock = new Thread(() -> {
            try {
                Thread.sleep(600);
                keptWhileLocked[0] = "old".equals(new String(Files.readAllBytes(installed), StandardCharsets.UTF_8));
            } catch (Exception ignored) {
            } finally {
                try { lock.close(); } catch (java.io.IOException ignored) {}
            }
        });
        unlock.start();
        ToolscreenInstallerMain.moveIntoPlace(download, installed);
        unlock.join();
        assertTrue(keptWhileLocked[0]);
        assertEquals("new", new String(Files.readAllBytes(installed), StandardCharsets.UTF_8));
        assertFalse(Files.exists(download));
    }

    public static class Sleeper {
        public static void main(String[] args) throws Exception { System.out.println("waiting"); Thread.sleep(30000); }
    }

    @Test @EnabledOnOs(OS.WINDOWS) void processCaptureTimeoutActuallyInterruptsOutputRead() throws Exception {
        long start = System.nanoTime();
        String classes = Paths.get(InstallerIoTest.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        ProcessCapture.Result result = ProcessCapture.run(new String[]{
            Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString(),
            "-cp", classes, Sleeper.class.getName()
        }, 250);
        assertEquals(124, result.exitCode, result.output);
        assertTrue((System.nanoTime() - start) / 1000000 < 8000);
    }

    @Test @EnabledOnOs(OS.WINDOWS) void readOnlyConfigIsPreservedAndTemporaryFileRemoved() throws Exception {
        Path path = temp.resolve("read-only.cfg");
        ConfigFile.write(path, "original");
        Files.setAttribute(path, "dos:readonly", true);
        try {
            assertThrows(Exception.class, () -> ConfigFile.write(path, "replacement"));
            assertEquals("original", new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
            try (java.util.stream.Stream<Path> paths = Files.list(temp)) { assertEquals(1, paths.count()); }
        } finally { Files.setAttribute(path, "dos:readonly", false); }
    }
}
