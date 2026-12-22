package com.easyinject;

import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinNT;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Lets a new launch or the installer stop a watcher that still waits for an earlier launch of the same
 * instance, so that the game is not injected twice and the old watcher does not keep the JAR open.
 */
final class WatcherTurn {
    // Shared by all processes of one instance; holds the process ID of the newest. Windows frees it when the
    // last of them exits.
    private final Pointer newest;
    private final int ours;

    private WatcherTurn(Pointer newest, int ours) {
        this.newest = newest;
        this.ours = ours;
    }

    static WatcherTurn take(String instance) {
        try {
            return take(instance, ProcessUtils.getCurrentProcessId());
        } catch (LinkageError | RuntimeException e) {
            return new WatcherTurn(null, 0); // Not worth stopping the launch for.
        }
    }

    static WatcherTurn take(String instance, int processId) {
        String name = "Local\\EasyInjectWatcher-" + UUID.nameUUIDFromBytes(instance.getBytes(StandardCharsets.UTF_8));
        WinNT.HANDLE mapping = Kernel32.INSTANCE.CreateFileMapping(
            WinBase.INVALID_HANDLE_VALUE, null, WinNT.PAGE_READWRITE, 0, 4, name);
        Pointer newest = mapping == null ? null
            : Kernel32.INSTANCE.MapViewOfFile(mapping, WinNT.SECTION_MAP_WRITE, 0, 0, 4);
        if (newest != null) {
            newest.setInt(0, processId);
        }
        return new WatcherTurn(newest, processId);
    }

    boolean isOver() {
        return newest != null && newest.getInt(0) != ours;
    }
}
