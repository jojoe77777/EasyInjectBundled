package com.easyinject;

import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinDef;
import com.sun.jna.platform.win32.WinNT;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class WrapperFilesTest {
    private static final String WRAPPER = "toolscreen-wrapper.exe";

    @TempDir Path temp;
    private Path folder;

    @BeforeEach
    void createFolder() {
        folder = temp.resolve("dlls/wrapper");
    }

    private static Map<String, WrapperFiles.Source> files(String version) {
        Map<String, WrapperFiles.Source> files = new LinkedHashMap<String, WrapperFiles.Source>();
        for (String name : new String[] { "x64/liblogger_x64.dll", "x64/Toolscreen.dll", "Toolscreen.jar", WRAPPER }) {
            files.put(name, () -> (name + " " + version).getBytes(StandardCharsets.UTF_8));
        }
        return files;
    }

    private void install(Map<String, WrapperFiles.Source> files) throws IOException {
        WrapperFiles.install(folder, files, "Toolscreen.exe");
    }

    private Map<String, String> installed() throws IOException {
        Map<String, String> found = new TreeMap<String, String>();
        try (Stream<Path> paths = Files.walk(folder)) {
            for (Path path : (Iterable<Path>) paths.filter(Files::isRegularFile)::iterator) {
                byte[] data = Files.readAllBytes(path);
                found.put(folder.relativize(path).toString().replace('\\', '/'),
                    data.length > 100 ? "program" : new String(data, StandardCharsets.UTF_8));
            }
        }
        return found;
    }

    private static Map<String, String> expected(String version) {
        Map<String, String> expected = new TreeMap<String, String>();
        for (String name : files(version).keySet()) expected.put(name, name + " " + version);
        return expected;
    }

    @Test
    void anInstallationReplacesTheOtherHelperAndLeavesNothingBehind() throws IOException {
        Files.createDirectories(folder.resolve("x64"));
        Files.write(folder.resolve("Toolscreen.exe"), new byte[] { 1 });
        Files.write(folder.resolve("x64/Toolscreen.dll.old-3"), new byte[] { 1 });
        Files.write(folder.resolve("Toolscreen.jar.new-1"), new byte[] { 1 });
        for (String version : new String[] { "1", "1", "2" }) {
            install(files(version));
            assertEquals(expected(version), installed());
        }
    }

    @Test
    void aFileThatIsMissingInTheBundleChangesNothing() throws IOException {
        install(files("1"));
        Map<String, WrapperFiles.Source> incomplete = files("2");
        incomplete.put(WRAPPER, () -> { throw new FileNotFoundException("missing"); });
        assertThrows(FileNotFoundException.class, () -> install(incomplete));
        assertEquals(expected("1"), installed());
    }

    /** A running wrapper and a loaded DLL can be renamed. */
    @Test @EnabledOnOs(OS.WINDOWS)
    void filesInUseAreReplaced() throws Exception {
        install(files("1"));
        Path windows = Paths.get(System.getenv("SystemRoot"), "System32");
        Files.copy(windows.resolve("ping.exe"), folder.resolve(WRAPPER), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Path dll = folder.resolve("x64/Toolscreen.dll");
        Files.copy(windows.resolve("version.dll"), dll, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Process running = new ProcessBuilder(folder.resolve(WRAPPER).toString(), "-n", "60", "127.0.0.1")
            .redirectErrorStream(true).redirectOutput(new File("NUL")).start();
        WinDef.HMODULE loaded = Kernel32.INSTANCE.LoadLibraryEx(dll.toString(), null, 0);
        try {
            assertNotNull(loaded);
            assertTrue(running.isAlive());
            install(files("2"));
            Map<String, String> expected = expected("2");
            expected.put(WRAPPER + ".old-1", "program");
            expected.put("x64/Toolscreen.dll.old-1", "program");
            assertEquals(expected, installed());
            install(files("3"));
            assertTrue(running.isAlive());
        } finally {
            Kernel32.INSTANCE.FreeLibrary(loaded);
            running.destroyForcibly().waitFor();
        }
        install(files("4"));
        assertEquals(expected("4"), installed());
    }

    /** Java opens its JAR so that nobody can rename it. */
    @Test @EnabledOnOs(OS.WINDOWS)
    void aFileThatCannotBeRenamedPutsEverythingBack() throws Exception {
        install(files("1"));
        Path jar = folder.resolve("Toolscreen.jar");
        try (RandomAccessFile open = new RandomAccessFile(jar.toFile(), "r")) {
            WrapperFiles.Problem e = assertThrows(WrapperFiles.Problem.class, () -> install(files("2")));
            assertEquals(jar.toFile(), e.file);
            assertTrue(new InstallerWindows("Toolscreen", "1").failed(InstallerWindows.Failure.of(e.getCause(), e.file)).plainText()
                .contains("Access to Toolscreen.jar was denied."));
            assertEquals(expected("1"), installed());

            Thread release = new Thread(() -> {
                try { Thread.sleep(700); open.close(); } catch (Exception ignored) { }
            });
            release.start();
            install(files("2"));
            release.join();
        }
        assertEquals(expected("2"), installed());
    }

    /** A virus scanner can hold a new file open. Other launches need the old wrapper until the new one is in place. */
    @Test @EnabledOnOs(OS.WINDOWS)
    void theWrapperStaysWhileItsNewFileIsInUse() throws Exception {
        install(files("1"));
        Path wrapper = folder.resolve(WRAPPER);
        Path added = folder.resolve(WRAPPER + ".new-1");
        AtomicBoolean held = new AtomicBoolean();
        AtomicInteger present = new AtomicInteger();
        AtomicInteger missing = new AtomicInteger();
        Thread scanner = new Thread(() -> {
            try {
                while (!Files.exists(added)) Thread.sleep(1);
                try (RandomAccessFile open = new RandomAccessFile(added.toFile(), "r")) {
                    held.set(true);
                    for (long end = System.nanoTime() + 1_000_000_000L; System.nanoTime() < end; Thread.sleep(5)) {
                        (Files.exists(wrapper) ? present : missing).incrementAndGet();
                    }
                }
            } catch (IOException | InterruptedException ignored) { }
        });
        scanner.start();
        install(files("2"));
        scanner.join();
        assertTrue(held.get());
        assertTrue(present.get() > 20 && missing.get() * 10 < present.get(), present + " times there, " + missing + " times missing");
        assertEquals(WRAPPER + " 2", installed().get(WRAPPER));
        assertFalse(installed().keySet().stream().anyMatch(name -> name.contains(".old-") || name.contains(".new-")));
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void twoInstallationsRunAfterEachOther() throws Exception {
        Kernel32.INSTANCE.GetCurrentProcessId(); // Loads JNA before the time counts.
        CountDownLatch taken = new CountDownLatch(1);
        Thread other = new Thread(() -> {
            WinNT.HANDLE mutex = Kernel32.INSTANCE.CreateMutex(null, true, "Local\\ToolscreenWrapperInstall");
            taken.countDown();
            try { Thread.sleep(800); } catch (InterruptedException ignored) { }
            Kernel32.INSTANCE.ReleaseMutex(mutex);
            Kernel32.INSTANCE.CloseHandle(mutex);
        });
        other.start();
        taken.await();
        long start = System.nanoTime();
        install(files("1"));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) >= 600);
        assertEquals(expected("1"), installed());
        other.join();
    }

    @Test
    void theHelperKnowsItsFolder() throws IOException {
        Files.createDirectories(folder);
        Files.write(folder.resolve(WRAPPER), new byte[] { 1 });
        for (String place : new String[] { "", "run/12/", "run/12/update/" }) {
            assertEquals(folder.toFile(), WrapperFiles.folder(folder.resolve(place + "Toolscreen.jar").toFile()), place);
        }
        File usual = new File(Main.getPreferredPersistentDllDir(), "wrapper");
        for (String place : new String[] { "../", "run/", "run/x/", "run/12/x/", "x/12/", "update/" }) {
            assertEquals(usual, WrapperFiles.folder(folder.resolve(place + "Toolscreen.jar").normalize().toFile()), place);
        }
        assertEquals(usual, WrapperFiles.folder(new File("C:\\Toolscreen.jar")));
    }
}
