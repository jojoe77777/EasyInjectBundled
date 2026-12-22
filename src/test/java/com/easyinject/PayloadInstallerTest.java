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
}
