package com.easyinject;

import com.easyinject.ProcessUtils.ProcessEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.IntPredicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProcessUtilsTest {
    private static final int GAME = 2348;

    /** The Java processes that are not skipped because of a JVM that they started. */
    private static List<Integer> leaves(Map<Integer, Long> times, IntPredicate mayBeGame, ProcessEntry... processes) {
        List<Integer> ids = new ArrayList<Integer>();
        for (ProcessEntry process : processes) {
            if (ProcessUtils.isJavaExecutable(process.exeName)
                && ProcessUtils.findJvmChild(Arrays.asList(processes), process.processId, times::get, mayBeGame) == null) {
                ids.add(process.processId);
            }
        }
        return ids;
    }

    private static List<Integer> leaves(Map<Integer, Long> times, ProcessEntry... processes) {
        return leaves(times, processId -> true, processes);
    }

    @Test
    void anOldProcessNamingTheGamesReusedIdIsNotItsChild() {
        Map<Integer, Long> times = new HashMap<Integer, Long>();
        times.put(GAME, 1000L);
        times.put(11036, 10L);
        ProcessEntry game = new ProcessEntry(GAME, 1, "javaw.exe");
        ProcessEntry orphan = new ProcessEntry(11036, GAME, "Discord.exe");
        ProcessEntry unreadable = new ProcessEntry(700, GAME, "service.exe");
        assertEquals(Arrays.asList(GAME), leaves(times, orphan, game, unreadable));
    }

    @Test
    void aLauncherShimIsSkippedForTheJvmItStarted() {
        Map<Integer, Long> times = new HashMap<Integer, Long>();
        times.put(GAME, 1000L);
        times.put(9000, 1000L);
        times.put(9004, 1001L);
        ProcessEntry shim = new ProcessEntry(GAME, 1, "javaw.exe");
        ProcessEntry jvm = new ProcessEntry(9000, GAME, "java.exe");
        ProcessEntry console = new ProcessEntry(9004, 9000, "conhost.exe");
        assertEquals(Arrays.asList(9000), leaves(times, shim, jvm, console));
        times.remove(GAME);
        assertEquals(Arrays.asList(9000), leaves(times, shim, jvm, console));
    }

    @Test
    void aGameWithAHelperProcessIsStillTheGame() {
        Map<Integer, Long> times = new HashMap<Integer, Long>();
        times.put(GAME, 1000L);
        times.put(9000, 1001L);
        times.put(9004, 1001L);
        ProcessEntry game = new ProcessEntry(GAME, 1, "javaw.exe");
        ProcessEntry javaTool = new ProcessEntry(9000, GAME, "java.exe");
        ProcessEntry tool = new ProcessEntry(9004, GAME, "crashhandler.exe");
        assertEquals(Arrays.asList(GAME, 9000), leaves(times, processId -> processId != 9000, game, javaTool, tool));
        assertEquals(Arrays.asList(GAME), leaves(times, game, tool));
    }

    /** Oracle's helper can run the JVM itself, so its folder name must not keep the game waiting for ever. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aJavaHelperIsAwaitedForThreeSecondsAtMost(@TempDir Path temp) throws Exception {
        for (String folder : new String[] {"javapath", "java8path"}) {
            Path exe = Files.createDirectory(temp.resolve(folder)).resolve("java.exe");
            Files.copy(Paths.get(System.getenv("SystemRoot"), "System32", "ping.exe"), exe);
            Process helper = new ProcessBuilder(exe.toString(), "-n", "30", "127.0.0.1").start();
            try {
                int id = 0;
                for (ProcessEntry process : ProcessUtils.snapshotProcesses()) {
                    if (process.exeName.equals("java.exe")
                        && exe.toString().equalsIgnoreCase(ProcessUtils.getProcessExecutablePath(process.processId))) id = process.processId;
                }
                assertTrue(ProcessUtils.isPendingJavaShim(id), folder);
                Thread.sleep(3100);
                assertFalse(ProcessUtils.isPendingJavaShim(id), folder);
            } finally {
                helper.destroyForcibly().waitFor();
            }
        }
        int self = ProcessUtils.getCurrentProcessId();
        assertTrue(ProcessUtils.hasModule(self, "jvm.dll"));
        assertFalse(ProcessUtils.hasModule(self, "vm.dll"));
    }

    private static String launcherOf(int processId, Map<Integer, Long> times, ProcessEntry... processes) {
        return String.valueOf(ProcessUtils.findLauncher(Arrays.asList(processes), processId, times::get,
            process -> process.exeName.equals("cmd.exe")));
    }

    @Test
    void theLauncherIsTheNearestAncestorThatOutlivesTheHook() {
        Map<Integer, Long> times = new HashMap<Integer, Long>();
        times.put(1, 10L);
        times.put(2, 20L);
        times.put(3, 30L);
        times.put(4, 40L);
        ProcessEntry shell = new ProcessEntry(1, 0, "explorer.exe");
        ProcessEntry launcher = new ProcessEntry(2, 1, "prismlauncher.exe");
        ProcessEntry cmd = new ProcessEntry(3, 2, "cmd.exe");
        ProcessEntry hook = new ProcessEntry(4, 3, "javaw.exe");
        assertEquals("2:20", launcherOf(4, times, shell, launcher, cmd, hook));
        assertEquals("2:20", launcherOf(3, times, shell, launcher, cmd, hook));
        assertEquals("null", launcherOf(4, times, shell, cmd, hook));
        times.put(2, 35L); // The launcher has exited and a later process has its ID.
        assertEquals("null", launcherOf(4, times, shell, launcher, cmd, hook));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void theWatcherWaitsForDownloadsOnlyWhileItsLauncherRuns() {
        int self = ProcessUtils.getCurrentProcessId();
        long created = ProcessUtils.getProcessCreationTime(self);
        ProcessUtils.ProcessIdentity running = ProcessUtils.ProcessIdentity.parse(self + ":" + created);
        ProcessUtils.ProcessIdentity reusedId = ProcessUtils.ProcessIdentity.parse(self + ":" + (created - 1));
        assertTrue(Main.shouldKeepWaiting(119_000, null));
        assertFalse(Main.shouldKeepWaiting(121_000, null));
        assertTrue(Main.shouldKeepWaiting(121_000, running));
        assertFalse(Main.shouldKeepWaiting(121_000, reusedId));
        assertFalse(Main.shouldKeepWaiting(31 * 60_000, running));
        assertNull(ProcessUtils.ProcessIdentity.parse(null));
        assertNull(ProcessUtils.ProcessIdentity.parse("12"));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aNewLaunchEndsTheWaitOfAnEarlierWatcher() {
        String name = "test-" + System.nanoTime();
        String instance = "Test|" + name;
        File folder = new File("C:\\" + name);
        WatcherTurn first = WatcherTurn.take(instance, folder, 1);
        WatcherTurn otherInstance = WatcherTurn.take(instance + "-other", new File("C:\\" + name + "-other"), 2);
        assertFalse(first.isOver());
        WatcherTurn second = WatcherTurn.take(instance, folder, 3);
        assertTrue(first.isOver());
        assertFalse(second.isOver());
        assertFalse(otherInstance.isOver());

        // An older JAR shares only the first name, and the EXE only the second.
        WatcherTurn.take(instance, null, 4);
        assertTrue(second.isOver());
        WatcherTurn third = WatcherTurn.take(instance, folder, 5);
        assertFalse(third.isOver());
        WatcherTurn.take("Other product|" + name, folder, 6);
        assertFalse(third.isOver());
        WatcherTurn.take(instance + "-exe", folder, 7);
        assertTrue(third.isOver());
    }

    /** Whether the path of the JAR has links resolved depends on the Java version. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void watchersInAJunctionAndInTheRealFolderShareOneName(@TempDir File temp) throws Exception {
        File real = new File(temp, "real"), link = new File(temp, "link");
        assertTrue(real.mkdir());
        assertEquals(0, ProcessCapture.run(new String[] {"cmd.exe", "/c", "mklink", "/J", link.getPath(), real.getPath()}, 10000).exitCode);
        try {
            WatcherTurn first = WatcherTurn.take("Test|a-" + System.nanoTime(), link, 1);
            assertFalse(first.isOver());
            WatcherTurn.take("Test|b-" + System.nanoTime(), real.toPath().toRealPath().toFile(), 2);
            assertTrue(first.isOver());
        } finally {
            assertTrue(link.delete());
        }
    }

    /** The EXE's test has the same value. */
    @Test
    void theJarAndTheExeShareOneNamePerInstance() {
        String name = "Local\\EasyInjectWatcher2-148fc3cce76b3278";
        assertEquals(name, WatcherTurn.sharedName("Toolscreen", "C:\\Games\\Prism\\instances\\Test"));
        assertEquals(name, WatcherTurn.sharedName("Toolscreen", "c:/games/PRISM/instances/test/"));
        assertFalse(name.equals(WatcherTurn.sharedName("Toolscreen", "C:\\Games\\Prism\\instances\\Test2")));
        assertFalse(WatcherTurn.sharedName("Toolscreen", "C:\\\u00c4").equals(WatcherTurn.sharedName("Toolscreen", "C:\\\u00e4")));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void realProcessesAreOrderedByStartTime() {
        int self = ProcessUtils.getCurrentProcessId();
        int parent = ProcessUtils.getParentProcessId(self);
        assertTrue(ProcessUtils.isChildOf(self, parent));
        assertFalse(ProcessUtils.isChildOf(parent, self));
    }
}
