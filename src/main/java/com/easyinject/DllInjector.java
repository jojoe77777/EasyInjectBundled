package com.easyinject;

import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinDef.*;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.platform.win32.WinNT.*;
import com.sun.jna.platform.win32.BaseTSD.SIZE_T;
import com.sun.jna.ptr.IntByReference;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * DLL injection implementation using CreateRemoteThread + LoadLibraryW.
 */
public class DllInjector {

    private static final WindowsNative.Kernel32Ex kernel32 = WindowsNative.Kernel32Ex.INSTANCE;
    private static final int ERROR_SHARING_VIOLATION = 32;

    /**
     * Result of injection attempt with error details.
     */
    public static class InjectionResult {
        public final boolean success;
        public final String error;
        public final int errorCode;
        /** The game has ended, so there is nothing left to inject. */
        boolean gameExited;
        /** The load has ended without loading the DLL and the game still runs, so a second attempt is safe. */
        boolean canRetry;
        
        public InjectionResult(boolean success, String error, int errorCode) {
            this.success = success;
            this.error = error;
            this.errorCode = errorCode;
        }
        
        public static InjectionResult success() {
            return new InjectionResult(true, null, 0);
        }
        
        public static InjectionResult failure(String error, int errorCode) {
            return new InjectionResult(false, error, errorCode);
        }
    }

    /**
     * Inject a DLL into the target process and return detailed result.
     */
    public static InjectionResult injectDllWithResult(int processId, Path dllPath) {
        return injectDllWithResult(processId, dllPath, 3000, message -> { });
    }

    static InjectionResult injectDllWithResult(int processId, Path dllPath, int waitMs, Consumer<String> log) {
        String dllPathStr = dllPath.toAbsolutePath().toString();
        
        // Check if DLL file exists
        if (!dllPath.toFile().exists()) {
            return InjectionResult.failure("DLL file does not exist: " + dllPathStr, 0);
        }

        // Open the target process with the access policy compiled for this artifact.
        HANDLE hProcess = kernel32.OpenProcess(
            InjectionAccessPolicy.requiredProcessAccess(),
            false,
            processId
        );

        if (hProcess == null) {
            int error = kernel32.GetLastError();
            InjectionResult result = InjectionResult.failure("OpenProcess failed: " + getErrorMessage(error), error);
            result.gameExited = error == 87; // There is no process with this ID.
            return result;
        }

        try {
            waitUntilReadable(dllPathStr, waitMs);
            InjectionResult result = injectDllToProcessWithResult(hProcess, dllPathStr);
            if (result.canRetry) {
                log.accept(result.error + "; trying a second time");
                Thread.sleep(100);
                result = injectDllToProcessWithResult(hProcess, dllPathStr);
            }
            return result;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return InjectionResult.failure("Interrupted", 0);
        } finally {
            kernel32.CloseHandle(hProcess);
        }
    }

    /**
     * Inject a DLL into the target process.
     * 
     * @param processId Target process ID
     * @param dllPath   Full path to the DLL file
     * @return true if injection succeeded, false otherwise
     */
    public static boolean injectDll(int processId, Path dllPath) {
        InjectionResult result = injectDllWithResult(processId, dllPath);
        if (!result.success) {
            System.err.println("[Injector] Injection failed: " + result.error);
        }
        return result.success;
    }
    
    /** Why Windows cannot open the DLL in the way it does to load it, or 0. */
    static int openError(String dllPath) {
        HANDLE file = Kernel32.INSTANCE.CreateFile(dllPath, WinNT.FILE_READ_DATA | WinNT.FILE_EXECUTE,
            WinNT.FILE_SHARE_READ | WinNT.FILE_SHARE_DELETE, null, WinNT.OPEN_EXISTING, 0, null);
        if (file == null || WinBase.INVALID_HANDLE_VALUE.equals(file)) {
            return Kernel32.INSTANCE.GetLastError();
        }
        kernel32.CloseHandle(file);
        return 0;
    }

    /** A virus scanner can have a new file open for a moment, and then Windows does not load it. */
    private static void waitUntilReadable(String dllPath, int waitMs) throws InterruptedException {
        long end = System.nanoTime() + waitMs * 1_000_000L;
        while (openError(dllPath) == ERROR_SHARING_VIOLATION && System.nanoTime() < end) {
            Thread.sleep(50);
        }
    }

    /**
     * The failure to report if the game has ended, or null. Its threads then end too, with the exit code of the
     * process, which looks like the address of a loaded DLL.
     */
    static InjectionResult gameExitedResult(HANDLE hProcess) {
        IntByReference exitCode = new IntByReference();
        if (!Kernel32.INSTANCE.GetExitCodeProcess(hProcess, exitCode) || exitCode.getValue() == WinBase.STILL_ACTIVE) {
            return null;
        }
        InjectionResult result = InjectionResult.failure(
            String.format("the game exited while loading this DLL (exit code 0x%08X)", exitCode.getValue()), 0);
        result.gameExited = true;
        return result;
    }

    private static String getErrorMessage(int error) {
        switch (error) {
            case 5: return "ERROR_ACCESS_DENIED - Need admin rights or process protection";
            case 6: return "ERROR_INVALID_HANDLE";
            case ERROR_SHARING_VIOLATION: return "ERROR_SHARING_VIOLATION - another program has the file open";
            case 87: return "ERROR_INVALID_PARAMETER";
            case 299: return "ERROR_PARTIAL_COPY - 32/64-bit mismatch?";
            default: return "Error code " + error;
        }
    }

    /**
     * Inject DLL into an already-opened process handle.
     */
    private static boolean injectDllToProcess(HANDLE hProcess, String dllPath) {
        InjectionResult result = injectDllToProcessWithResult(hProcess, dllPath);
        return result.success;
    }

    /**
     * Inject DLL into an already-opened process handle, returning detailed result.
     */
    private static InjectionResult injectDllToProcessWithResult(HANDLE hProcess, String dllPath) {
        // Convert DLL path to wide string (UTF-16LE with null terminator)
        byte[] dllPathBytes = (dllPath + "\0").getBytes(StandardCharsets.UTF_16LE);
        int pathSize = dllPathBytes.length;

        // Allocate memory in target process
        Pointer remoteMem = kernel32.VirtualAllocEx(
            hProcess,
            null,
            new SIZE_T(pathSize),
            WindowsNative.MEM_COMMIT | WindowsNative.MEM_RESERVE,
            WindowsNative.PAGE_READWRITE
        );

        if (remoteMem == null) {
            int error = kernel32.GetLastError();
            return InjectionResult.failure("VirtualAllocEx failed: " + getErrorMessage(error), error);
        }

        boolean pathInUse = false;
        try {
            // Write DLL path to allocated memory
            IntByReference bytesWritten = new IntByReference();
            boolean writeSuccess = kernel32.WriteProcessMemory(
                hProcess,
                remoteMem,
                dllPathBytes,
                pathSize,
                bytesWritten
            );

            if (!writeSuccess) {
                int error = kernel32.GetLastError();
                return InjectionResult.failure("WriteProcessMemory failed: " + getErrorMessage(error), error);
            }

            // Get LoadLibraryW address from kernel32.dll
            // Use Kernel32Ascii interface because GetProcAddress expects ANSI function names
            HMODULE hKernel32 = WindowsNative.Kernel32Ascii.INSTANCE.GetModuleHandleA("kernel32.dll");
            if (hKernel32 == null) {
                return InjectionResult.failure("GetModuleHandle(kernel32.dll) failed", kernel32.GetLastError());
            }

            Pointer loadLibraryAddr = WindowsNative.Kernel32Ascii.INSTANCE.GetProcAddress(hKernel32, "LoadLibraryW");
            if (loadLibraryAddr == null) {
                return InjectionResult.failure("GetProcAddress(LoadLibraryW) failed", kernel32.GetLastError());
            }

            // Create remote thread to call LoadLibraryW
            IntByReference threadId = new IntByReference();
            HANDLE hThread = kernel32.CreateRemoteThread(
                hProcess,
                null,
                new SIZE_T(0),
                loadLibraryAddr,
                remoteMem,
                0,
                threadId
            );

            if (hThread == null) {
                int error = kernel32.GetLastError();
                return InjectionResult.failure("CreateRemoteThread failed: " + getErrorMessage(error), error);
            }

            try {
                // Wait for the thread to complete (10 second timeout)
                int wait = kernel32.WaitForSingleObject(hThread, 10000);
                if (wait != WindowsNative.WAIT_OBJECT_0) {
                    int error = wait == WindowsNative.WAIT_TIMEOUT ? 0 : kernel32.GetLastError();
                    pathInUse = true;
                    return InjectionResult.failure(wait == WindowsNative.WAIT_TIMEOUT
                        ? "LoadLibraryW did not finish within 10 seconds (it may still complete)"
                        : "WaitForSingleObject failed: " + getErrorMessage(error), error);
                }

                InjectionResult exited = gameExitedResult(hProcess);
                if (exited != null) {
                    return exited;
                }

                // The exit code is the low half of the module handle, so a loaded DLL can also give 0.
                IntByReference exitCode = new IntByReference();
                if (kernel32.GetExitCodeThread(hThread, exitCode) && exitCode.getValue() == 0
                    && !ProcessUtils.hasModule(hProcess, new File(dllPath).getName())) {
                    int error = openError(dllPath);
                    InjectionResult result = InjectionResult.failure("LoadLibraryW failed in the target (" + (error != 0
                        ? "the file cannot be opened: " + getErrorMessage(error)
                        : "DLL blocked, missing dependency or wrong architecture") + ")", error);
                    result.canRetry = true;
                    return result;
                }
                return InjectionResult.success();
            } finally {
                kernel32.CloseHandle(hThread);
            }

        } finally {
            // Free the allocated memory, unless the remote thread may still read it
            if (!pathInUse) {
                kernel32.VirtualFreeEx(hProcess, remoteMem, new SIZE_T(0), WindowsNative.MEM_RELEASE);
            }
        }
    }

    /**
     * Inject multiple DLLs into the target process.
     * 
     * @param processId Target process ID
     * @param dllPaths  List of DLL paths to inject
     * @return Number of DLLs successfully injected
     */
    public static int injectDlls(int processId, java.util.List<Path> dllPaths) {
        int successCount = 0;
        for (Path dllPath : dllPaths) {
            if (injectDll(processId, dllPath)) {
                successCount++;
            }
            // Small delay between injections
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return successCount;
    }
}
