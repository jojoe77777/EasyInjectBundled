package com.easyinject;

import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinNT;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The folder that the wrapper command of every instance points to. Its files are used by running games, which does not stop an
 * installation: Windows lets a running EXE and a loaded DLL be renamed. Keep in step with common/wrapper_install.h.
 */
final class WrapperFiles {
    interface Source {
        byte[] read() throws IOException;
    }

    /** Names the file that could not be written or replaced. */
    static final class Problem extends IOException {
        final File file;

        Problem(Path file, IOException cause) {
            super(cause.toString(), cause);
            this.file = file.toFile();
        }
    }

    private static final int LOCK_TIMEOUT_MS = 30000;
    private static final int WAIT_TIMEOUT = 0x102;

    private WrapperFiles() {
    }

    /** For the files of one launch, in the folder of the wrapper. The wrapper creates it and deletes it. */
    static File launchFolder(File folder, String processId) {
        return new File(folder, "run/" + processId);
    }

    /** An update for one launch. The wrapper runs it. */
    static File updateFolder(File launchFolder) {
        return new File(launchFolder, "update");
    }

    static boolean isProcessId(String text) {
        return text != null && text.matches("[0-9]+");
    }

    /** The wrapper starts the JAR in its own folder, or in the folder of one launch. An installation starts elsewhere. */
    static File folder(File jar) {
        File folder = jar.getAbsoluteFile().getParentFile();
        if (hasWrapper(folder)) return folder;
        File launch = folder.getName().equalsIgnoreCase("update") ? folder.getParentFile() : folder;
        File run = launch.getParentFile();
        if (isProcessId(launch.getName()) && run.getName().equalsIgnoreCase("run") && hasWrapper(run.getParentFile())) {
            return run.getParentFile();
        }
        return new File(Main.getPreferredPersistentDllDir(), "wrapper");
    }

    private static boolean hasWrapper(File folder) {
        return new File(folder, WrapperCommand.FILE_NAME).isFile();
    }

    /** Installs all files of this JAR and the JAR itself, under the name that the wrapper starts. */
    static void installBundled(File folder, File jar, String jarName) throws IOException {
        Map<String, Source> files = new LinkedHashMap<String, Source>();
        for (String arch : new String[] { "x64", "arm64" }) {
            String toolscreen = "/dlls/Toolscreen_" + arch + ".dll";
            String logger = "liblogger_" + arch + ".dll";
            String layer = "VK_LAYER_TOOLSCREEN_obs_redirect.json";
            // Test builds have no files for ARM64.
            if (arch.equals("arm64") && !(isBundled(toolscreen) && isBundled("/dlls/" + logger))) continue;
            files.put(arch + "/" + logger, () -> readBundled("/dlls/" + logger));
            files.put(arch + "/" + layer, () -> readBundled("/dlls/" + layer));
            files.put(arch + "/Toolscreen.dll", () -> readBundled(toolscreen));
        }
        files.put(WrapperCommand.FILE_NAME, () -> readBundled("/wrapper/" + WrapperCommand.FILE_NAME));
        files.put(jarName, () -> Files.readAllBytes(jar.toPath()));
        install(folder.toPath(), files, jarName.substring(0, jarName.length() - 4) + ".exe");
    }

    private static boolean isBundled(String resource) {
        return WrapperFiles.class.getResource(resource) != null;
    }

    private static byte[] readBundled(String resource) throws IOException {
        try (InputStream in = WrapperFiles.class.getResourceAsStream(resource)) {
            if (in == null) throw new FileNotFoundException("This JAR was built without " + resource.substring(1) + ".");
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(8192, in.available()));
            byte[] buffer = new byte[64 * 1024];
            int n;
            while ((n = in.read(buffer)) >= 0) out.write(buffer, 0, n);
            return out.toByteArray();
        }
    }

    private static final class Change {
        final Path target;
        /** The new file until it is in place. Null if the target only goes away. */
        final Path added;
        /** The old file, once it has made room. */
        Path old;
        boolean done;

        Change(Path target, Path added) {
            this.target = target;
            this.added = added;
        }
    }

    /**
     * Puts all files in place in their order and then removes the other helper, or leaves everything as it was and throws. The
     * helper has to be the last file: when an update is stopped in the middle, the old one is still there and asks again.
     */
    static void install(Path folder, Map<String, Source> files, String otherHelper) throws IOException {
        WinNT.HANDLE lock = lock();
        List<Change> changes = new ArrayList<Change>();
        try {
            Set<Path> folders = new LinkedHashSet<Path>();
            folders.add(folder);
            for (String name : files.keySet()) folders.add(folder.resolve(name).getParent());
            for (Path path : folders) {
                createFolder(path);
                removeLeftovers(path);
            }

            for (Map.Entry<String, Source> file : files.entrySet()) {
                Path target = folder.resolve(file.getKey());
                byte[] data = file.getValue().read();
                if (matches(target, data)) continue;
                Change change = new Change(target, numbered(target, ".new-"));
                changes.add(change);
                write(change, data);
            }
            Path other = folder.resolve(otherHelper);
            if (Files.exists(other)) changes.add(new Change(other, null));
            for (Change change : changes) replace(change);
        } catch (IOException | RuntimeException e) {
            undo(changes);
            throw e;
        } finally {
            unlock(lock);
        }
        // Files that a game or a wrapper still uses stay until a later installation.
        for (Change change : changes) {
            if (change.old != null) delete(change.old);
        }
    }

    private static void undo(List<Change> changes) {
        for (int i = changes.size() - 1; i >= 0; i--) {
            Change change = changes.get(i);
            try {
                if (change.done && change.added != null && !delete(change.target)) {
                    rename(change.target, numbered(change.target, ".old-"), change.target);
                }
                if (change.old != null) rename(change.old, change.target, change.target);
            } catch (IOException e) {
                System.err.println("Could not put back " + change.target + ": " + e);
            }
            if (change.added != null) delete(change.added);
        }
    }

    private static void createFolder(Path folder) throws IOException {
        try {
            Files.createDirectories(folder);
        } catch (IOException e) {
            throw new Problem(folder, e);
        }
    }

    private static void removeLeftovers(Path folder) {
        String[] names = folder.toFile().list();
        for (String name : names == null ? new String[0] : names) {
            if (name.contains(".old-") || name.contains(".new-")) delete(folder.resolve(name));
        }
    }

    private static boolean delete(Path path) {
        try {
            return Files.deleteIfExists(path);
        } catch (IOException e) {
            return false;
        }
    }

    private static Path numbered(Path path, String kind) {
        for (int number = 1; ; number++) {
            Path result = path.resolveSibling(path.getFileName() + kind + number);
            if (!Files.exists(result)) return result;
        }
    }

    private static boolean matches(Path path, byte[] data) {
        try {
            return Files.isRegularFile(path) && Files.size(path) == data.length && Arrays.equals(Files.readAllBytes(path), data);
        } catch (IOException e) {
            return false;
        }
    }

    private static void write(Change change, byte[] data) throws IOException {
        try (FileChannel file = FileChannel.open(change.added, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer rest = ByteBuffer.wrap(data);
            while (rest.hasRemaining()) file.write(rest);
            file.force(true);
        } catch (IOException e) {
            throw new Problem(change.target, e);
        }
    }

    /**
     * Virus scanners open a new file for a moment, and Java opens a JAR so that it cannot be renamed. The old file goes back
     * before each wait, because another launch may need it.
     */
    private static void replace(Change change) throws IOException {
        for (int attempt = 0; ; attempt++) {
            try {
                if (Files.exists(change.target)) {
                    Path old = numbered(change.target, ".old-");
                    Files.move(change.target, old);
                    change.old = old;
                }
                if (change.added != null) Files.move(change.added, change.target);
                change.done = true;
                return;
            } catch (FileSystemException e) {
                if (change.old != null) {
                    rename(change.old, change.target, change.target);
                    change.old = null;
                }
                waitAfter(attempt, e, change.target);
            }
        }
    }

    private static void rename(Path from, Path to, Path shown) throws IOException {
        for (int attempt = 0; ; attempt++) {
            try {
                Files.move(from, to);
                return;
            } catch (FileSystemException e) {
                waitAfter(attempt, e, shown);
            }
        }
    }

    private static void waitAfter(int attempt, FileSystemException e, Path shown) throws Problem {
        if (attempt == 50) throw new Problem(shown, e);
        try {
            Thread.sleep(100);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Problem(shown, e);
        }
    }

    /** One installation at a time. The EXE uses the same name. */
    private static WinNT.HANDLE lock() throws IOException {
        try {
            WinNT.HANDLE mutex = Kernel32.INSTANCE.CreateMutex(null, false, "Local\\ToolscreenWrapperInstall");
            if (mutex != null && Kernel32.INSTANCE.WaitForSingleObject(mutex, LOCK_TIMEOUT_MS) == WAIT_TIMEOUT) {
                Kernel32.INSTANCE.CloseHandle(mutex);
                throw new IOException("Another installation is still running");
            }
            return mutex;
        } catch (LinkageError e) {
            return null; // JNA is blocked. Two installations at once are rare.
        }
    }

    private static void unlock(WinNT.HANDLE mutex) {
        if (mutex == null) return;
        Kernel32.INSTANCE.ReleaseMutex(mutex);
        Kernel32.INSTANCE.CloseHandle(mutex);
    }
}
