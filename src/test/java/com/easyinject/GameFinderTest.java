package com.easyinject;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.*;

@EnabledOnOs(OS.WINDOWS)
class GameFinderTest {
    /** Stands in for a JVM of the game or of another program: prints its process ID and waits. */
    public static class Waiter {
        public static void main(String[] args) throws Exception {
            for (int i = 0; i < args.length; i++) {
                if (args[i].equals("--child")) {
                    List<String> command = new ArrayList<String>(Arrays.asList(java(), "-cp", System.getProperty("java.class.path"), args[++i]));
                    command.addAll(Arrays.asList(args).subList(i + 1, args.length));
                    new ProcessBuilder(command).redirectOutput(new File("child.txt")).start();
                    for (int n = 0; n < 200 && new File("child.txt").length() == 0; n++) Thread.sleep(50);
                    break;
                }
            }
            System.out.println(ProcessUtils.getCurrentProcessId());
            System.out.flush();
            System.in.read();
        }
    }

    /** A crash helper that a mod starts. */
    public static class Helper {
        public static void main(String[] args) throws Exception {
            Waiter.main(args);
        }
    }

    private static final String GAME = "-XX:HeapDumpPath=MojangTricksIntelDriversForPerformance_javaw.exe_minecraft.exe.heapdump";

    @TempDir Path temp;
    private final List<Process> started = new ArrayList<Process>();
    private final List<String> log = new ArrayList<String>();
    private File instance;

    private static String java() {
        return Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString();
    }

    @BeforeEach
    void createInstance() throws IOException {
        instance = Files.createDirectory(temp.resolve("instance")).toFile();
    }

    @AfterEach
    void endProcesses() throws Exception {
        for (Process process : started) process.destroyForcibly().waitFor();
        Path child = instance.toPath().resolve("child.txt");
        // The child reads from its parent, so it has ended too. Its folder can be removed a moment later.
        for (int i = 0; i < 100 && Files.exists(child) && !child.toFile().delete(); i++) Thread.sleep(50);
    }

    private int start(File folder, String instId, String jvmArgument, String... args) throws IOException {
        List<String> command = new ArrayList<String>(Arrays.asList(java(), jvmArgument, "-cp", System.getProperty("java.class.path"),
            Waiter.class.getName()));
        command.addAll(Arrays.asList(args));
        ProcessBuilder pb = new ProcessBuilder(command).directory(folder).redirectError(ProcessBuilder.Redirect.INHERIT);
        pb.environment().put("INST_ID", instId);
        Process process = pb.start();
        started.add(process);
        return Integer.parseInt(new java.io.BufferedReader(new java.io.InputStreamReader(process.getInputStream())).readLine());
    }

    private GameFinder finder(long launchTime) {
        Set<String> dirs = new TreeSet<String>(String.CASE_INSENSITIVE_ORDER);
        Main.addTargetDirectory(dirs, instance);
        return new GameFinder(dirs, "a", launchTime, log::add);
    }

    private long skipped(int processId) {
        return log.stream().filter(line -> line.startsWith("PID " + processId + " ")).count();
    }

    @Test
    void onlyTheGameOfThisInstanceIsFoundAndOthersAreLoggedOnce() throws Exception {
        int otherFolder = start(temp.toFile(), "a", GAME);
        int otherInstance = start(instance, "b", GAME);
        int tool = start(instance, "a", "-Da=b");
        GameFinder finder = finder(0);
        for (int i = 0; i < 3; i++) assertEquals(0, finder.find());
        for (int processId : new int[] {otherFolder, otherInstance, tool}) assertEquals(1, skipped(processId), log.toString());
        assertTrue(finder.javaProcessCount() >= 4);
        int game = start(instance, "a", GAME);
        assertEquals(game, finder.find());
        assertEquals(0, skipped(game));
    }

    @Test
    void aGameLeftFromAnEarlierLaunchIsNotInjectedAgain() throws Exception {
        int old = start(instance, "a", GAME);
        long launch = ProcessUtils.getProcessCreationTime(old) + 25_000_000; // 2.5 s later
        while (ProcessUtils.ageMs(launch) < 0) Thread.sleep(50);
        GameFinder finder = finder(launch);
        assertEquals(0, finder.find());
        assertEquals(0, finder.find());
        assertEquals(1, log.stream().filter(line -> line.contains("PID " + old) && line.contains("an older game of this instance")).count());
        assertEquals(old, finder(launch - 10_000_000).find()); // within the tolerance
        assertEquals(old, finder(0).find()); // started by an older version of the pre-launch step
        assertEquals(old, finder(launch + 36_000_000_000L).find()); // the clock was set back by an hour
        assertEquals(start(instance, "a", GAME), finder.find());
    }

    @Test
    void aHelperStartedByAModDoesNotHideTheGame() throws Exception {
        int game = start(instance, "a", GAME, "--child", Helper.class.getName(), "net.minecraft.client.main.Main");
        assertEquals(game, finder(0).find());
        assertTrue(ProcessUtils.isStillTheJvm(game));
        assertFalse(ProcessUtils.isStillTheJvm(1)); // no such process
    }

    @Test
    void theJvmThatAShimStartedIsUsedInsteadOfTheShim() throws Exception {
        int shim = start(instance, "a", GAME, "--child", Waiter.class.getName(), "net.minecraft.client.main.Main");
        int found = finder(0).find();
        assertEquals(Integer.parseInt(new String(Files.readAllBytes(new File(instance, "child.txt").toPath()), StandardCharsets.US_ASCII).trim()), found);
        assertFalse(ProcessUtils.isStillTheJvm(shim));
    }

    @Test
    void onlyANewerJvmWithTheGamesMainClassIsARestart() throws Exception {
        int game = start(instance, "a", GAME);
        long created = ProcessUtils.getProcessCreationTime(game);
        start(instance, "a", GAME, "net.minecraft.client.main.Main", "--accessToken", "x"); // a tool that is told about the game
        GameFinder finder = finder(0);
        finder.lookForRestart(created);
        assertEquals(0, finder.find());
        assertEquals(0, skipped(game));
        Path args = Files.write(temp.resolve("relaunch.arg"), ("\"-cp\"\n\"" + System.getProperty("java.class.path").replace("\\", "\\\\")
            + "\"\n\"com.cleanroommc.Stub\" --accessToken x").getBytes(System.getProperty("sun.jnu.encoding")));
        // There is no such class here, so only the command line is checked.
        assertTrue(GameFinder.isRestartedGame("java @\"" + args + "\"", instance.getPath()));
    }

    @Test
    void restartedGamesAreToldApartFromTools() throws Exception {
        String client = " --username a --gameDir . --accessToken c --tweakClass d";
        Files.write(temp.resolve("game.arg"), ("# comment\r\n\"-Xmx2G\"\r\n\"-cp\" \"C:\\\\a b\\\\c.jar;d.jar\"\r\n-Da=\"b c\"\r\n"
            + "\"com.gtnewhorizons.retrofuturabootstrap.MainStartOnFirstThread\"\r\n\"--accessToken\"\r\n\"c\"\r\n").getBytes(StandardCharsets.US_ASCII));
        Files.write(temp.resolve("server.arg"), "-p lib\n--add-modules ALL-MODULE-PATH\ncpw.mods.bootstraplauncher.BootstrapLauncher --launchTarget forgeserver".getBytes(StandardCharsets.US_ASCII));
        for (String command : new String[] {
                "java -cp w;a.jar -Xmx2G -Dcleanroom.relauncher.mainClass=x com.cleanroommc.relauncher.wrapper.RelaunchMainWrapper" + client,
                "\"C:\\a b\\javaw.exe\" -cp \"a b.jar\" --add-opens java.base/a=ALL-UNNAMED net.minecraft.launchwrapper.Launch" + client,
                "java -p a --module x/net.minecraft.client.main.Main" + client,
                "java -cp NewLaunch.jar org.prismlauncher.EntryPoint",
                "java @game.arg", "java \"@" + temp.resolve("game.arg") + "\""}) {
            assertTrue(GameFinder.isRestartedGame(command, temp.toString()), command);
        }
        for (String command : new String[] {"java", "java -cp a.jar", "java -jar net.minecraft.launchwrapper.Launch" + client,
                "java -cp a.jar net.minecraft.launchwrapper.Launch", // no token: a server
                "java -cp a.jar my.CrashHelper net.minecraft.client.main.Main" + client,
                "java -Da=net.minecraft.client.main.Main -cp net.minecraft.client.main.Main my.Tool" + client,
                "java -Xms16M -cp a.jar me.eigenraven.lwjgl3ify.relauncherstub.RelauncherStubMain 5 true javaw game.arg",
                "java " + GAME + " my.Tool" + client, "java @server.arg nogui", "java @missing.arg", "java @."}) {
            assertFalse(GameFinder.isRestartedGame(command, temp.toString()), command);
        }
    }

    @Test
    void aGameOn32BitJavaIsReportedAndNotInjected() throws Exception {
        Path cmd = Paths.get(System.getenv("SystemRoot"), "SysWOW64", "cmd.exe");
        if (!Files.exists(cmd)) return;
        Path exe = Files.copy(cmd, temp.resolve("java.exe"));
        Process game = new ProcessBuilder(exe.toString(), "/D", "/C", "echo 1& set /p x= & rem net.minecraft.client.main.Main")
            .directory(instance).start();
        started.add(game);
        game.getInputStream().read();
        GameFinder finder = finder(0);
        assertEquals(0, finder.find());
        assertEquals(0, finder.find());
        assertEquals(1, log.stream().filter(line -> line.contains("32-bit Java")).count(), log.toString());
        assertFalse(ProcessUtils.is32BitProcess(ProcessUtils.getCurrentProcessId()));
    }
}
