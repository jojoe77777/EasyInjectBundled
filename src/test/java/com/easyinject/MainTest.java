package com.easyinject;

import com.sun.jna.platform.win32.Kernel32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class MainTest {
    /** Runs its arguments as prelaunch.txt lines, like a pre-launch command does. ' stands for ". */
    public static class PrelaunchRunner {
        public static void main(String[] args) throws Exception {
            int exit = 0;
            if (Boolean.getBoolean("test.noJna")) {
                if (Main.findLauncherArgument() != null) throw new AssertionError("JNA was not blocked");
                System.out.println("blocked");
            }
            for (String line : args) exit = Main.runPrelaunchLine(line.replace('\'', '"'), new File("."));
            System.out.println("exit " + exit);
            System.exit(exit);
        }
    }

    @TempDir Path temp;

    private File folder(String path) throws IOException {
        return Files.createDirectories(temp.resolve(path)).toFile();
    }

    private void file(String path) throws IOException {
        Path file = temp.resolve(path);
        Files.createDirectories(file.getParent());
        Files.write(file, new byte[0]);
    }

    @Test
    void aMinecraftFolderIsTheGameFolderUnlessItIsAnInstance() throws Exception {
        file("instances/a/instance.cfg");
        assertEquals(folder("instances/a"), Main.instanceRootFor(folder("instances/a")));
        assertEquals(folder("instances/a"), Main.instanceRootFor(folder("instances/a/.minecraft")));
        file("instances/a/minecraft/instance.json");
        assertEquals(folder("instances/a"), Main.instanceRootFor(folder("instances/a/minecraft")));
        assertEquals(folder("other/b"), Main.instanceRootFor(folder("other/b/.minecraft")));

        file("instances/Minecraft/instance.cfg");
        assertEquals(folder("instances/Minecraft"), Main.instanceRootFor(folder("instances/Minecraft")));
        assertEquals(folder("instances/Minecraft"), Main.instanceRootFor(folder("instances/Minecraft/.minecraft")));
        assertEquals(folder("profiles/minecraft"), Main.instanceRootFor(folder("profiles/minecraft")));
        file("profiles/c/minecraft/instance.json");
        assertEquals(folder("profiles/c"), Main.instanceRootFor(folder("profiles/c/minecraft")));
    }

    @Test
    void theLogIsInTheInstanceFolder() throws Exception {
        file("instances/a/instance.cfg");
        File log = new File(folder("instances/a"), "injector.log");
        assertEquals(log, Main.injectorLogFile(folder("instances/a").getPath()));
        assertEquals(log, Main.injectorLogFile(folder("instances/a/.minecraft").getPath()));
        assertEquals(log, Main.injectorLogFile(folder("instances/a/minecraft").getPath()));
    }

    @Test
    void prelaunchTxtNextToAnInstanceNamedMinecraftStillWorks() throws Exception {
        File jarDir = folder("profiles/minecraft");
        File old = temp.resolve("profiles/prelaunch.txt").toFile();
        file("profiles/prelaunch.txt");
        Main.ensurePrelaunchTxtExists(jarDir, jarDir);
        assertEquals(old, Main.findPrelaunchTxt(jarDir, jarDir));
        assertTrue(old.delete());
        Main.ensurePrelaunchTxtExists(jarDir, jarDir);
        assertEquals(new File(jarDir, "prelaunch.txt"), Main.findPrelaunchTxt(jarDir, jarDir));

        File instance = folder("instances/minecraft");
        assertEquals(new File(instance, "prelaunch.txt"), Main.findPrelaunchTxt(instance, folder("instances/minecraft/.minecraft")));
    }

    @Test
    void prelaunchTxtIsReadAsUtf8OrAnsi() {
        Charset ansi = Charset.forName("windows-1252");
        List<String> expected = Arrays.asList("# Zo\u00eb", "", "echo \u00e9");
        String text = "# Zo\u00eb\r\n\r\necho \u00e9";
        assertEquals(expected, Main.readPrelaunchLines(text.getBytes(StandardCharsets.UTF_8), ansi));
        assertEquals(expected, Main.readPrelaunchLines(("\uFEFF" + text + "\n").getBytes(StandardCharsets.UTF_8), ansi));
        assertEquals(expected, Main.readPrelaunchLines(text.getBytes(ansi), ansi));
        assertEquals(0, Main.readPrelaunchLines(new byte[0], ansi).size());
        assertEquals(0, Main.readPrelaunchLines("\uFEFF".getBytes(StandardCharsets.UTF_8), ansi).size());
    }

    private static Process startRunner(ProcessBuilder.Redirect output, String... lines) throws IOException {
        return startRunner(output, new String[0], lines);
    }

    private static Process startRunner(ProcessBuilder.Redirect output, String[] jvmArguments, String... lines) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString());
        pb.command().addAll(Arrays.asList(jvmArguments));
        pb.command().addAll(Arrays.asList("-cp", System.getProperty("java.class.path"), PrelaunchRunner.class.getName()));
        pb.command().addAll(Arrays.asList(lines));
        return pb.redirectOutput(output).redirectError(ProcessBuilder.Redirect.INHERIT).start();
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void aProgramLeftRunningByPrelaunchTxtDoesNotHoldTheLauncher() throws Exception {
        long start = System.nanoTime();
        Process runner = startRunner(ProcessBuilder.Redirect.PIPE, "echo hi", "start '' /B ping -n 9 127.0.0.1", "exit 3");
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (InputStream in = runner.getInputStream()) {
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) >= 0) output.write(buffer, 0, n);
        }
        assertEquals(3, runner.waitFor());
        assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start) < 6);
        String text = output.toString("US-ASCII");
        assertTrue(text.startsWith("hi"), text);
        assertTrue(text.trim().endsWith("exit 3"), text);
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void prelaunchOutputReachesAFile() throws Exception {
        File log = temp.resolve("out.txt").toFile();
        assertEquals(0, startRunner(ProcessBuilder.Redirect.to(log), "echo hi").waitFor());
        assertEquals("hi\r\nexit 0", new String(Files.readAllBytes(log.toPath()), StandardCharsets.US_ASCII).trim());
    }

    /** Antivirus and app control policies can block JNA's DLL. The launcher must not stop the game for that. */
    @Test @EnabledOnOs(OS.WINDOWS)
    void aBlockedJnaDllDoesNotStopTheLaunch() throws Exception {
        File log = temp.resolve("out.txt").toFile();
        String[] blocked = { "-Dtest.noJna=true", "-Djna.nosys=true", "-Djna.tmpdir=" + Files.createFile(temp.resolve("not a folder")) };
        assertEquals(0, startRunner(ProcessBuilder.Redirect.to(log), blocked, "echo hi").waitFor());
        assertEquals("blocked\r\nhi\r\nexit 0", new String(Files.readAllBytes(log.toPath()), StandardCharsets.US_ASCII).trim());
    }

    @Test
    void aLongWaitChecksLessOften() {
        assertEquals(100, Main.pollIntervalMs(0));
        assertEquals(100, Main.pollIntervalMs(120_000));
        assertEquals(500, Main.pollIntervalMs(120_001));
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void aLauncherIsReopenedWithItsDataFolderOnly() throws Exception {
        String exe = "C:\\Program Files\\Prism\\prismlauncher.exe";
        String data = folder("my data").getPath();
        List<String> plain = Arrays.asList(exe);
        List<String> withDir = Arrays.asList(exe, "--dir", data);
        String quoted = "\"" + exe + "\" ";
        assertEquals(plain, Main.launcherRestartCommand(exe, "", ""));
        assertEquals(plain, Main.launcherRestartCommand(exe, quoted, data));
        assertEquals(plain, Main.launcherRestartCommand(exe, quoted + "--launch d --show-window", data));
        assertEquals(plain, Main.launcherRestartCommand(exe, quoted + "--dir", data));
        assertEquals(plain, Main.launcherRestartCommand(exe, quoted + "--dir \"" + data + "\\gone\"", data));
        assertEquals(withDir, Main.launcherRestartCommand(exe, quoted + "--dir \"" + data + "\" --launch a", ""));
        assertEquals(withDir, Main.launcherRestartCommand(exe, quoted + "-l a -d \"" + data + "\\\\\"", ""));
        assertEquals(withDir, Main.launcherRestartCommand(exe, quoted + "\"--dir=" + data + "\"", ""));
        assertEquals(plain, Main.launcherRestartCommand(exe, quoted + "-d \"my data\"", data + "\\"));
        file("my data/prismlauncher.cfg");
        assertEquals(withDir, Main.launcherRestartCommand(exe, quoted + "-d \"my data\"", data + "\\"));
    }

    @Test
    void atLauncherIsFoundByClassOrJar() {
        for (String command : new String[] {
                "javaw -classpath \"ATLauncher.exe;lib\" com.atlauncher.App", "javaw -jar ATLauncher.jar --x",
                "\"C:\\Java\\bin\\javaw.exe\" -Xmx1G -jar \"C:\\My Apps\\atlauncher.jar\"", "java -jar D:/a/ATLauncher.jar"}) {
            assertTrue(AtLauncherSupport.isAtLauncherCommand(command), command);
        }
        for (String command : new String[] {null, "", "java -cp ATLauncher.jar AnotherApp", "java -jar NotATLauncher.jar",
                "java -jar ATLauncher.jar.old", "java -jar other.jar ATLauncher.jar", "java -jar \"C:\\ATLauncher.jar\\b.jar\""}) {
            assertFalse(AtLauncherSupport.isAtLauncherCommand(command), command);
        }
    }

    // The same command lines as in tests/launcher_parity_test.cpp.
    @Test @EnabledOnOs(OS.WINDOWS)
    void aForgeClientIsMinecraftButItsInstallerAndServerAreNot() {
        String client = " --username a --version b --accessToken c --launchTarget forge_client";
        for (String command : new String[] {
                "java net.minecraft.client.main.Main", "java net.fabricmc.loader.impl.launch.knot.KnotClient",
                "java -cp a.jar net.minecraftforge.bootstrap.ForgeBootstrap" + client,
                "java -cp a.jar net.neoforged.some.new.EntryPoint" + client}) {
            assertTrue(Main.isLikelyMinecraftCommandLine(command), command);
        }
        for (String command : new String[] {null, "", " ", "java -jar ATLauncher.jar",
                "java net.minecraftforge.bootstrap.ForgeBootstrap --launchTarget forge_server",
                "java -cp a.jar net.minecraftforge.installer.SimpleInstaller --installServer",
                "java -cp a.jar net.neoforged.some.new.Server --gameDir .", "java -jar neoforge-installer.jar",
                "java @libraries/net/neoforged/neoforge/win_args.txt nogui",
                "java -Ddescription=net.neoforged.some.new.EntryPoint OtherApp --accessToken c",
                "java -cp libraries/net/neoforged/a.jar OtherApp --accessToken c"}) {
            assertFalse(Main.isLikelyMinecraftCommandLine(command), command);
        }
    }

    @Test
    void minecraftIsRecognizedOnATurkishSystem() {
        String command = "java -XX:HeapDumpPath=MojangTricksIntelDriversForPerformance_javaw.exe_minecraft.exe.heapdump a.B";
        Locale before = Locale.getDefault();
        Locale.setDefault(new Locale("tr", "TR"));
        try {
            assertTrue(Main.isLikelyMinecraftCommandLine(command));
        } finally {
            Locale.setDefault(before);
        }
    }

    @Test
    void onlyAGdLauncherInstanceIsTurnedAway() throws Exception {
        Path json = temp.resolve("instance.json");
        Files.write(json, "{\"_version\":\"1\",\"name\":\"a\",\"game_configuration\":{\"version\":null},\"launcher\":{}}".getBytes(StandardCharsets.UTF_8));
        assertTrue(InstanceJson.isGdLauncher(json.toFile()));
        for (String other : new String[] {"{\"id\":\"1.16.1\",\"launcher\":{\"name\":\"a\"}}", "{\"game_configuration\":1}", "[]", "", "{"}) {
            Files.write(json, other.getBytes(StandardCharsets.UTF_8));
            assertFalse(InstanceJson.isGdLauncher(json.toFile()), other);
        }
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void aGameStartedThroughAJunctionIsInTheInstance() throws Exception {
        String real = folder("real/inst/.minecraft").getPath();
        String sibling = folder("real/inst2/.minecraft").getPath();
        String link = temp.resolve("link").toString();
        assertEquals(0, ProcessCapture.run(new String[] {"cmd.exe", "/c", "mklink", "/J", link, temp.resolve("real").toString()}, 10000).exitCode);
        try {
            for (String target : new String[] {real, link + "\\inst\\.minecraft"}) {
                Set<String> dirs = new TreeSet<String>(String.CASE_INSENSITIVE_ORDER);
                Main.addTargetDirectory(dirs, new File(target));
                assertTrue(Main.isTargetDirectory(dirs, real + "\\"));
                assertTrue(Main.isTargetDirectory(dirs, link + "\\inst\\.minecraft\\"));
                assertFalse(Main.isTargetDirectory(dirs, sibling));
                assertFalse(Main.isTargetDirectory(dirs, link + "\\inst2\\.minecraft"));
                assertFalse(Main.isTargetDirectory(dirs, link + "\\inst\\gone"));
                assertFalse(Main.isTargetDirectory(dirs, "?:<"));
            }
        } finally {
            Files.delete(Paths.get(link));
        }
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void aRunningImageIsFoundWithoutTasklist() throws Exception {
        Path exe = temp.resolve("EasyInjectTest" + System.nanoTime() + ".exe");
        Files.copy(Paths.get(System.getenv("SystemRoot"), "System32", "ping.exe"), exe);
        String name = exe.getFileName().toString();
        assertFalse(ProcessUtils.isImageRunning(name));
        Process ping = new ProcessBuilder(exe.toString(), "-n", "30", "127.0.0.1").start();
        try {
            assertTrue(ProcessUtils.isImageRunning(name.toUpperCase(java.util.Locale.ROOT)));
        } finally {
            ping.destroyForcibly().waitFor();
        }
        assertFalse(ProcessUtils.isImageRunning(name));
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void aDllThatWindowsRefusesIsNotReportedAsInjected() throws Exception {
        int self = ProcessUtils.getCurrentProcessId();
        DllInjector.InjectionResult loaded = DllInjector.injectDllWithResult(self, Paths.get(System.getenv("SystemRoot"), "System32", "version.dll"));
        assertTrue(loaded.success, loaded.error);

        Path broken = Files.write(temp.resolve("broken.dll"), "text".getBytes(StandardCharsets.US_ASCII));
        int errorMode = Kernel32.INSTANCE.SetErrorMode(0x8001); // no message box about the bad file
        try {
            DllInjector.InjectionResult refused = DllInjector.injectDllWithResult(self, broken);
            assertFalse(refused.success);
            assertTrue(refused.error.contains("LoadLibraryW failed"), refused.error);
        } finally {
            Kernel32.INSTANCE.SetErrorMode(errorMode);
        }
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void exclusionPathsKeepTheirAccents() {
        String command = Main.printPathsCommand("@(('C:\\Users\\Zo'+[char]0xEB), 'C:\\Games')");
        ProcessCapture.Result result = ProcessCapture.run(new String[] {
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command}, 30000);
        assertEquals(0, result.exitCode, result.output);
        assertEquals("C:\\Users\\Zo\u00eb\nC:\\Games", result.output);
        result = ProcessCapture.run(new String[] {
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", Main.printPathsCommand("$null")}, 30000);
        assertEquals("", result.output);
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void exclusionPathsArePrintedWhenPolicyBlocksDotNet() {
        String constrained = "$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage'; ";
        for (String[] c : new String[][] {
                {"@('C:\\a b', 'C:\\Games')", "0", "C:\\a b\r\nC:\\Games\r\n"}, {"$null", "0", ""}, {"$(throw 'x')", "1", ""}}) {
            ProcessCapture.Result result = ProcessCapture.run(new String[] {
                "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", constrained + Main.printPathsCommand(c[0])}, 30000);
            assertEquals(c[1], String.valueOf(result.exitCode), result.output);
            assertEquals(c[2], result.output);
        }
    }

    // <compatibility-policy>
    @Test @EnabledOnOs(OS.WINDOWS)
    void anExcludedParentFolderCoversItsContents() throws Exception {
        String[][] cases = {
            {"C:\\Users\\Jo", "C:\\Users\\jo\\.config\\a\\dlls", "True"},
            {"C:\\a\\dlls\\", "C:\\a\\dlls", "True"},
            {"C:\\a\\dlls\\*", "C:\\a\\dlls", "True"},
            {"C:/a/dlls", "C:\\a\\dlls", "True"},
            {"C:\\", "C:\\a", "True"},
            {"\\\\server\\share\\a", "\\\\server\\share\\a\\b", "True"},
            {"C:\\a\\dlls", "C:\\a\\dlls2", "False"},
            {"C:\\a\\dlls\\b", "C:\\a\\dlls", "False"},
            {"\\\\server\\share\\a", "C:\\a", "False"},
        };
        StringBuilder script = new StringBuilder(Main.DEFENDER_PATH_FUNCTIONS);
        StringBuilder expected = new StringBuilder();
        for (String[] c : cases) {
            script.append("Write-Output (Covered '").append(c[0]).append("' '").append(c[1]).append("')\n");
            expected.append(c[2]).append("\r\n");
        }
        Path file = Files.write(temp.resolve("covered.ps1"), script.toString().getBytes(StandardCharsets.US_ASCII));
        ProcessCapture.Result result = ProcessCapture.run(new String[] {
            "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", file.toString()}, 30000);
        assertEquals(expected.toString(), result.output);
    }
    // </compatibility-policy>
}
