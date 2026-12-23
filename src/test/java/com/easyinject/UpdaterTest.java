package com.easyinject;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.jar.Attributes;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;

import static org.junit.jupiter.api.Assertions.*;

class UpdaterTest {
    /** Stands in for the new version's watcher. */
    public static class Watcher {
        public static void main(String[] args) throws Exception {
            Files.write(Paths.get("started.txt"), String.join(" ", args).getBytes(StandardCharsets.UTF_8));
        }
    }

    @TempDir Path temp;
    private Path instance;
    private Path target;
    private Path download;

    @BeforeEach
    void createFiles() throws Exception {
        instance = Files.createDirectory(temp.resolve("RSG! 100% %PATH% a&b^ (1) Zo\u00eb"));
        target = Files.write(instance.resolve("Toolscreen.jar"), "old".getBytes(StandardCharsets.UTF_8));
        download = Files.createDirectory(temp.resolve("dlls ! %OS% & \u00e9")).resolve("update-9.jar");
        writeJar(download);
    }

    private static void writeJar(Path path) throws IOException {
        Manifest manifest = new Manifest();
        manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        manifest.getMainAttributes().put(Attributes.Name.MAIN_CLASS, Watcher.class.getName());
        String entry = Watcher.class.getName().replace('.', '/') + ".class";
        try (JarOutputStream jar = new JarOutputStream(Files.newOutputStream(path), manifest);
             InputStream in = Watcher.class.getResourceAsStream("/" + entry)) {
            jar.putNextEntry(new ZipEntry(entry));
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) >= 0) jar.write(buffer, 0, n);
        }
    }

    private Process schedule() throws IOException {
        return Updater.scheduleReplaceAndWatcherSpawn(
            Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString(),
            instance.toString(), download.toFile(), target.toFile());
    }

    private void awaitUpdate(Process script, byte[] expected) throws Exception {
        assertTrue(script.waitFor(20, TimeUnit.SECONDS));
        assertArrayEquals(expected, Files.readAllBytes(target));
        assertFalse(Updater.updateFailedMarker(target.toFile()).exists());
        Path started = instance.resolve("started.txt");
        for (int i = 0; i < 200 && !(Files.exists(started) && Files.size(started) > 0); i++) Thread.sleep(50);
        assertEquals("--watcher", new String(Files.readAllBytes(started), StandardCharsets.UTF_8));
        try (Stream<Path> files = Files.list(instance)) { assertEquals(2, files.count()); }
        try (Stream<Path> files = Files.list(download.getParent())) { assertEquals(0, files.count()); }
        // The folder cannot be removed until the started JVM has exited.
        for (int i = 0; i < 200 && !instance.toFile().renameTo(temp.resolve("done").toFile()); i++) Thread.sleep(50);
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void updateIsInstalledInAwkwardFoldersOnceTheParentExits() throws Exception {
        byte[] expected = Files.readAllBytes(download);
        Process script = schedule();
        assertFalse(script.waitFor(1500, TimeUnit.MILLISECONDS));
        assertArrayEquals("old".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(target));
        script.getOutputStream().close(); // Windows does the same when the parent exits.
        awaitUpdate(script, expected);
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void updateWaitsForALockedJarButThenStartsNoWatcher() throws Exception {
        byte[] expected = Files.readAllBytes(download);
        Process script;
        try (RandomAccessFile lock = new RandomAccessFile(target.toFile(), "r")) {
            script = schedule();
            script.getOutputStream().close();
            assertFalse(script.waitFor(4, TimeUnit.SECONDS));
        }
        assertTrue(script.waitFor(20, TimeUnit.SECONDS));
        assertArrayEquals(expected, Files.readAllBytes(target));
        assertFalse(Updater.updateFailedMarker(target.toFile()).exists());
        Thread.sleep(2000);
        try (Stream<Path> files = Files.list(instance)) { assertEquals(1, files.count()); }
        try (Stream<Path> files = Files.list(download.getParent())) { assertEquals(0, files.count()); }
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void aWriteProtectedJarIsReportedBeforeTheLaunchStops() throws Exception {
        Files.setAttribute(target, "dos:readonly", true);
        try {
            assertThrows(IOException.class, this::schedule);
            try (Stream<Path> files = Files.list(instance)) { assertEquals(1, files.count()); }
        } finally {
            Files.setAttribute(target, "dos:readonly", false);
        }
    }

    @Test
    void aConnectionThatClosesEarlyIsNotASuccessfulDownload() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread serve = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    int ends = 0;
                    while (ends < 2) {
                        int c = socket.getInputStream().read();
                        if (c == '\n') ends++; else if (c != '\r') ends = 0;
                    }
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nshort".getBytes(StandardCharsets.US_ASCII));
                } catch (IOException ignored) {
                }
            });
            serve.start();
            String url = "http://" + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort() + "/a.jar";
            assertThrows(IOException.class, () -> Updater.downloadToFile(url, temp.resolve("a.jar").toFile(), null));
            serve.join();
        }
    }

    /** The game waits for the check, and each byte of a slow answer restarts the read timeout. */
    @Test
    void aServerThatAnswersVerySlowlyDoesNotHoldUpTheLaunch() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread serve = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    for (byte b : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".getBytes(StandardCharsets.US_ASCII)) {
                        socket.getOutputStream().write(b);
                        Thread.sleep(100);
                    }
                } catch (IOException | InterruptedException ignored) {
                }
            });
            serve.setDaemon(true);
            serve.start();
            String url = "http://" + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort() + "/latest";
            long start = System.nanoTime();
            assertThrows(IOException.class, () -> Updater.fetchLatestRelease(url, 1000));
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 2500);
        }
        // Other errors are still reported at once.
        assertThrows(java.net.ConnectException.class, () -> Updater.fetchLatestRelease("http://127.0.0.1:1/", 5000));
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void theUpdatedWatcherStartsInAFolderOutsideTheCodePage() throws Exception {
        Path folder = Files.createDirectory(temp.resolve("1.16.1 \u2605"));
        instance = Files.createDirectory(folder.resolve(".minecraft"));
        target = Files.write(folder.resolve("Toolscreen.jar"), "old".getBytes(StandardCharsets.UTF_8));
        byte[] expected = Files.readAllBytes(download);
        Process script = schedule();
        script.getOutputStream().close();
        assertTrue(script.waitFor(20, TimeUnit.SECONDS));
        assertArrayEquals(expected, Files.readAllBytes(target));
        Path started = instance.resolve("started.txt");
        for (int i = 0; i < 200 && !(Files.exists(started) && Files.size(started) > 0); i++) Thread.sleep(50);
        assertEquals("--watcher", new String(Files.readAllBytes(started), StandardCharsets.UTF_8));
        for (int i = 0; i < 200 && !folder.toFile().renameTo(temp.resolve("done").toFile()); i++) Thread.sleep(50);
    }

    @Test
    void onlyACompleteMatchingJarIsAccepted() throws Exception {
        long size = Files.size(download);
        java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
        String digest = "sha256:" + String.format("%064x", new java.math.BigInteger(1, sha.digest(Files.readAllBytes(download))));
        DownloadCheck.requireValidJar(download.toFile(), size, digest);
        DownloadCheck.requireValidJar(download.toFile(), -1, null);
        assertThrows(IOException.class, () -> DownloadCheck.requireValidJar(download.toFile(), size + 1, null));
        assertThrows(IOException.class, () -> DownloadCheck.requireValidJar(download.toFile(), size, "sha256:00"));
        Files.write(download, Arrays.copyOf(Files.readAllBytes(download), (int) size / 2));
        assertThrows(IOException.class, () -> DownloadCheck.requireValidJar(download.toFile(), -1, null));
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void prelaunchLinesKeepTheirQuotes() throws Exception {
        Path tool = Files.createDirectory(temp.resolve("a (x86) b")).resolve("my tool.cmd");
        Files.write(tool, "@if \"%~2\"==\"last & arg\" exit /b 7\r\n@exit /b 1\r\n".getBytes(StandardCharsets.US_ASCII));
        assertEquals(7, Main.prelaunchLineProcess("\"" + tool + "\" -jar \"last & arg\"").start().waitFor());
        assertEquals(7, Main.prelaunchLineProcess("call \"" + tool + "\" -jar \"last & arg\"").start().waitFor());
        assertEquals(5, Main.prelaunchLineProcess("exit 5").start().waitFor());
        assertEquals(1, Main.prelaunchLineProcess("\"" + tool + "\"").start().waitFor());
    }
}
