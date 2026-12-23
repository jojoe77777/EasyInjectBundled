package com.easyinject;

import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinNT;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Lets a new launch or the installer stop a watcher that still waits for an earlier launch of the same
 * instance, so that the game is not injected twice and the old watcher does not keep the JAR open.
 */
final class WatcherTurn {
    // Shared by all processes of one instance; each holds the process ID of the newest. Windows frees them when
    // the last process exits.
    private final List<Pointer> newest = new ArrayList<Pointer>();
    private final int ours;

    private WatcherTurn(int ours) {
        this.ours = ours;
    }

    /**
     * instance is "&lt;product&gt;|&lt;path&gt;", the key that older versions of the JAR use. The EXE and newer versions
     * use the product and the folder.
     */
    static WatcherTurn take(String instance, File instanceRoot) {
        try {
            return take(instance, instanceRoot, ProcessUtils.getCurrentProcessId());
        } catch (LinkageError | RuntimeException e) {
            return new WatcherTurn(0); // Not worth stopping the launch for.
        }
    }

    static WatcherTurn take(String instance, File instanceRoot, int processId) {
        WatcherTurn turn = new WatcherTurn(processId);
        turn.share("Local\\EasyInjectWatcher-" + UUID.nameUUIDFromBytes(instance.getBytes(StandardCharsets.UTF_8)));
        if (instanceRoot != null) {
            String product = instance.split("\\|", 2)[0];
            turn.share(sharedName(product, instanceRoot.getAbsolutePath()));
            try {
                // Whether the path of the JAR has links resolved depends on the Java version.
                turn.share(sharedName(product, instanceRoot.toPath().toRealPath().toString()));
            } catch (IOException | RuntimeException e) {
                // The name above is enough.
            }
        }
        return turn;
    }

    private void share(String name) {
        WinNT.HANDLE mapping = Kernel32.INSTANCE.CreateFileMapping(
            WinBase.INVALID_HANDLE_VALUE, null, WinNT.PAGE_READWRITE, 0, 4, name);
        Pointer view = mapping == null ? null
            : Kernel32.INSTANCE.MapViewOfFile(mapping, WinNT.SECTION_MAP_WRITE, 0, 0, 4);
        if (view != null) {
            view.setInt(0, ours);
            newest.add(view);
        }
    }

    /** The name that the EXE uses too: 64-bit FNV-1a over UTF-16LE. Keep in step with common/watcher_process.h. */
    static String sharedName(String product, String instanceRoot) {
        String path = instanceRoot.replace('/', '\\');
        if (path.endsWith("\\")) {
            path = path.substring(0, path.length() - 1);
        }
        long hash = 0xcbf29ce484222325L;
        for (char c : (product + "|" + path).toCharArray()) {
            // Only A to Z, because Java and C++ disagree about the case of some other letters.
            int lower = c >= 'A' && c <= 'Z' ? c + 32 : c;
            hash = (hash ^ (lower & 0xff)) * 0x100000001b3L;
            hash = (hash ^ (lower >> 8)) * 0x100000001b3L;
        }
        return String.format("Local\\EasyInjectWatcher2-%016x", hash);
    }

    boolean isOver() {
        for (Pointer view : newest) {
            if (view.getInt(0) != ours) {
                return true;
            }
        }
        return false;
    }
}
