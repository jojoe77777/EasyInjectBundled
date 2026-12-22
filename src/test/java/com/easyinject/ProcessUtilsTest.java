package com.easyinject;

import com.easyinject.ProcessUtils.ProcessEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProcessUtilsTest {
    private static final int GAME = 2348;

    private static List<Integer> leaves(Map<Integer, Long> times, ProcessEntry... processes) {
        List<Integer> ids = new ArrayList<Integer>();
        for (ProcessUtils.ProcessInfo process : ProcessUtils.findJavaLeafProcesses(Arrays.asList(processes), times::get)) {
            ids.add(process.processId);
        }
        return ids;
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
        String instance = "test-" + System.nanoTime();
        WatcherTurn first = WatcherTurn.take(instance, 1);
        WatcherTurn otherInstance = WatcherTurn.take(instance + "-other", 2);
        assertFalse(first.isOver());
        WatcherTurn second = WatcherTurn.take(instance, 3);
        assertTrue(first.isOver());
        assertFalse(second.isOver());
        assertFalse(otherInstance.isOver());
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
