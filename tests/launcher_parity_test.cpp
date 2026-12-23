#include "../common/launcher_support.h"
#include "../common/modrinth.h"
#include <iostream>
#include <windows.h>

static void require(bool value, const char *message) {
    if (!value)
        throw std::runtime_error(message);
}
template <class F> static void rejects(F f, const char *message) {
    bool threw = false;
    try {
        f();
    } catch (const std::exception &) {
        threw = true;
    }
    require(threw, message);
}
static void createDatabase(const std::filesystem::path &path, const char *schema) {
    sqlite3 *db = nullptr;
    require(sqlite3_open(path.u8string().c_str(), &db) == SQLITE_OK, "create fixture");
    int rc = sqlite3_exec(db, schema, nullptr, nullptr, nullptr);
    sqlite3_close(db);
    require(rc == SQLITE_OK, "create schema");
}
static std::string scalar(Modrinth::Database &db, const char *sql) {
    Modrinth::Statement s(db, sql);
    require(s.row(), "missing row");
    return s.text(0);
}

static void testInstanceJson() {
    const auto change = [](const char *text, const char *command) {
        return InstanceJson::parse(InstanceJson::update(InstanceJson::parse(text), command));
    };
    const auto installed = change(R"({"id":"1.16.1"})", "run");
    require(installed["launcher"]["preLaunchCommand"] == "run" && installed["launcher"]["enableCommands"] == true,
            "ATLauncher install");
    const auto removed = change(installed.dump().c_str(), "");
    require(removed["launcher"].empty() && removed["id"] == "1.16.1",
            "ATLauncher uninstall removes the command and the override");
    const auto kept = change(R"({"launcher":{"preLaunchCommand":"run","enableCommands":true,"wrapperCommand":"wrap",)"
                             R"("postExitCommand":""}})", "");
    require(!kept["launcher"].contains("preLaunchCommand") && kept["launcher"]["enableCommands"] == true &&
                kept["launcher"]["wrapperCommand"] == "wrap",
            "ATLauncher uninstall keeps the user's other commands");
    require(change(R"({"launcher":{"enableCommands":true}})", "")["launcher"]["enableCommands"] == true,
            "ATLauncher uninstall without a command changes nothing");
}

static void testRestartCommand(const std::filesystem::path &root) {
    const auto restart = [](const std::string &arguments, const std::string &workingDir = "C:\\Apps") {
        return LauncherSupport::restartCommand("C:\\My Apps\\prismlauncher.exe",
                                               "\"C:\\My Apps\\prismlauncher.exe\"" + arguments, workingDir);
    };
    const std::string exe = "\"C:\\My Apps\\prismlauncher.exe\"";
    require(restart("") == exe && restart(" --launch 1.16.1 --show-window") == exe, "restart without a data folder");
    require(LauncherSupport::restartCommand("C:\\prism.exe", "", "") == "\"C:\\prism.exe\"", "unreadable command line");
    for (const auto *option : {" --dir \"D:\\my data\"", " --dir=\"D:\\my data\"", " -d \"D:\\my data\" --launch 1.16.1"})
        require(restart(option) == exe + " --dir \"D:\\my data\"", "restart with the data folder only");
    const auto rootFolder = LauncherSupport::arguments(restart(" -d D:\\"));
    require(rootFolder.size() == 3 && rootFolder[2] == "D:\\", "a trailing backslash does not escape the quote");
    const auto data = root / "data";
    std::filesystem::create_directories(data);
    require(restart(" --dir data", data.u8string()) == exe, "a relative data folder that cannot be confirmed");
    std::ofstream(data / "prismlauncher.cfg") << "[General]";
    require(restart(" --dir data", data.u8string()) == exe + " --dir \"" + data.u8string() + "\"", "relative data folder");
}

static void testInstanceRoot(const std::filesystem::path &root) {
    namespace fs = std::filesystem;
    const auto folder = [&](const char *path, const char *config = nullptr) {
        fs::create_directories(root / path);
        if (config)
            std::ofstream(root / path / config) << "{}";
        return root / path;
    };
    const auto isRoot = [&](const fs::path &path, const fs::path &expected, const char *message) {
        require(LauncherSupport::instanceRoot(path) == expected, message);
    };
    const auto prism = folder("instances/1.16.1", "instance.cfg");
    isRoot(prism, prism, "a folder with another name is the instance");
    isRoot(folder("instances/1.16.1/.minecraft", "instance.json"), prism, "game folder of a Prism instance");
    const auto at = folder("instances/Minecraft", "instance.json");
    isRoot(at, at, "an instance named Minecraft");
    isRoot(folder("instances/Minecraft/minecraft"), at, "game folder of an instance named Minecraft");
    isRoot(folder("other/minecraft"), root / "other", "without an instance the parent is used as before");
    const auto profile = folder("profiles/minecraft");
    isRoot(profile, profile, "a Modrinth profile named minecraft");
    isRoot(folder("profiles/game/minecraft", "instance.json"), root / "profiles" / "game", "game folder of a Modrinth profile");
    const auto readsFrom = [&](const fs::path &exeFolder, const fs::path &expected, const char *message) {
        require(LauncherSupport::prelaunchFile(exeFolder) == expected / "prelaunch.txt", message);
    };
    readsFrom(at, at, "prelaunch.txt of an instance named Minecraft");
    for (const auto &parent : {root / "instances", root / "profiles"})
        std::ofstream(parent / "prelaunch.txt") << "echo old";
    readsFrom(at, root / "instances", "the file that older versions read from the parent folder");
    readsFrom(profile, root / "profiles", "the older file of a Modrinth profile");
    readsFrom(prism, prism, "other instances do not read the parent folder");
    readsFrom(prism / ".minecraft", prism, "an EXE in the game folder uses the instance's file");
    std::ofstream(at / "prelaunch.txt") << "echo new";
    readsFrom(at, at, "the instance's own prelaunch.txt wins");
    createDatabase(root / "app.db", "CREATE TABLE profiles(path TEXT PRIMARY KEY, override_hook_pre_launch TEXT); INSERT "
                                    "INTO profiles VALUES('minecraft',NULL),('game',NULL)");
    const auto detected = [&](const char *path) {
        const auto found = Modrinth::detect(root / path);
        return found ? found->path : "";
    };
    require(detected("profiles/minecraft") == "minecraft" && detected("profiles/game/minecraft") == "game" &&
                detected("profiles/game") == "game",
            "Modrinth profiles are found by the same rule");
}

int main() {
    namespace fs = std::filesystem;
    auto root =
        fs::temp_directory_path() / (L"EasyInject parity \u914d\u7f6e " + std::to_wstring(GetCurrentProcessId()));
    try {
        const std::string base = "\"$INST_DIR/Toolscreen.exe\" --prelaunch";
        require(LauncherSupport::isMinecraft("java net.minecraft.client.main.Main"), "vanilla entry point");
        require(LauncherSupport::isMinecraft("java net.fabricmc.loader.impl.launch.knot.KnotClient"),
                "Fabric entry point");
        require(!LauncherSupport::isMinecraft("java -jar ATLauncher.jar"), "do not inject launcher");
        const std::string heapDump = "MojangTricksIntelDriversForPerformance_javaw.exe_minecraft.exe.heapdump";
        require(LauncherSupport::isMinecraft("java -XX:HeapDumpPath=" + heapDump + " -cp a.jar some.new.Loader"),
                "a mod loader with an unknown entry point");
        require(!LauncherSupport::isMinecraft("java -Ddescription=-XX:HeapDumpPath=" + heapDump + " OtherApp"),
                "the driver marker must be its own argument");
        const std::string client = " --username a --version b --accessToken c --launchTarget forge_client";
        require(LauncherSupport::isMinecraft("java -cp a.jar net.minecraftforge.bootstrap.ForgeBootstrap" + client),
                "Forge entry point");
        require(LauncherSupport::isMinecraft("java -cp a.jar net.neoforged.some.new.EntryPoint" + client),
                "NeoForge entry point");
        const std::string file = "javaw \"@C:\\Users\\a b\\Temp\\lwjgl3ify-relaunch-12.arg\"", driver = " -XX:HeapDumpPath=" + heapDump;
        for (const std::string &game : {file, "java -cp a.jar com.gtnewhorizons.retrofuturabootstrap.MainStartOnFirstThread" + client,
                                        "java -Xmx1G --add-opens a/b=c -cp a.jar com.cleanroommc.relauncher.wrapper.RelaunchMainWrapper" + client,
                                        "java -cp a.jar top.outlands.foundation.boot.Foundation" + client,
                                        "java -cp a.jar net.minecraft.client.main.Main" + client,
                                        std::string("java -cp a.jar org.prismlauncher.EntryPoint")})
            require(LauncherSupport::isMinecraft(game) && LauncherSupport::runsGameClass(game), game.c_str());
        for (const std::string &helper : {"java" + driver + " -cp a.jar some.Helper net.minecraft.client.main.Main \"\"" + client,
                                          "java" + driver + " -jar helper.jar net.minecraft.client.main.Main" + client,
                                          std::string("java -cp a.jar net.minecraft.client.main.Main --version b")})
            require(LauncherSupport::isMinecraft(helper) && !LauncherSupport::runsGameClass(helper), helper.c_str());
        require(LauncherSupport::mainClass("java -cp a.jar --add-modules ALL -Dx=y -m a.b/Some.Main c") == "some.main" &&
                    LauncherSupport::mainClass("java -jar a.jar b").empty() && LauncherSupport::mainClass(file).empty(),
                "main class of a command line");
        for (const char *other : {"java -cp a.jar com.gtnewhorizons.retrofuturabootstrap.Main nogui", "java -cp a.jar com.cleanroommc.some.Tool",
                                  "java -cp a.jar top.outlands.foundation.boot.Foundation nogui", "java @java9args.txt -jar server.jar",
                                  "javaw -cp a.jar me.eigenraven.lwjgl3ify.relauncherstub.RelauncherStubMain 1 true javaw C:/lwjgl3ify-relaunch-1.arg",
                                  "java net.minecraftforge.bootstrap.ForgeBootstrap --launchTarget forge_server",
                                  "java -cp a.jar net.minecraftforge.installer.SimpleInstaller --installServer",
                                  "java -cp a.jar net.neoforged.some.new.Server --gameDir .", "java -jar neoforge-installer.jar",
                                  "java @libraries/net/neoforged/neoforge/win_args.txt nogui",
                                  "java -Ddescription=net.neoforged.some.new.EntryPoint OtherApp --accessToken c",
                                  "java -cp libraries/net/neoforged/a.jar OtherApp --accessToken c"})
            require(!LauncherSupport::isMinecraft(other), other);
        require(!LauncherSupport::isMinecraft("java -Ddescription=net.minecraft.client.main.Main OtherApp"),
                "entry point must be an argument");
        require(LauncherSupport::isAtLauncher("java -jar C:/Apps/ATLauncher.jar"), "AT JAR detection");
        require(!LauncherSupport::isAtLauncher("java -cp ATLauncher.jar AnotherApp"),
                "do not mistake a classpath dependency for ATLauncher");
        testInstanceJson();
        testRestartCommand(root / "restart");
        testInstanceRoot(root / "roots");
        fs::create_directories(root / "profiles" / "quoted ' profile" / "minecraft");
        auto old = root / "app.db";
        createDatabase(old, "CREATE TABLE profiles(path TEXT PRIMARY KEY, override_hook_pre_launch TEXT, memory "
                            "INTEGER); INSERT INTO profiles VALUES('quoted '' profile',NULL,4096); INSERT INTO "
                            "profiles VALUES('other','echo sentinel',1234);");
        auto profile = Modrinth::detect(root / "profiles" / "quoted ' profile" / "minecraft");
        require(profile.has_value(), "legacy profile and minecraft subdirectory detection");
        require(!Modrinth::expandsHookVariables(*profile), "legacy versions do not expand hook variables");
        Modrinth::update(*profile, base);
        Modrinth::update(*profile, base);
        {
            Modrinth::Database db(old);
            require(scalar(db, "SELECT override_hook_pre_launch FROM profiles WHERE memory=4096") == base,
                    "legacy install");
            require(scalar(db, "SELECT override_hook_pre_launch FROM profiles WHERE path='other'") == "echo sentinel",
                    "other profile unchanged");
        }
        Modrinth::update(*profile, std::nullopt);
        {
            Modrinth::Database db(old);
            require(scalar(db, "SELECT override_hook_pre_launch IS NULL FROM profiles WHERE memory=4096") == "1",
                    "legacy uninstall null");
        }
        Modrinth::update({old, "other"}, base);
        {
            Modrinth::Database db(old);
            require(scalar(db, "SELECT override_hook_pre_launch FROM profiles WHERE path='other' AND memory=1234") ==
                        base,
                    "legacy install overwrites an existing hook");
        }
        rejects([&] { Modrinth::update({old, "missing"}, base); }, "missing profile rejected");
        // Current schema with JSONB and a custom profiles directory separate from app.db.
        auto modern = root / "settings" / "app.db";
        fs::create_directories(modern.parent_path());
        createDatabase(modern,
                       "PRAGMA journal_mode=WAL; CREATE TABLE instances(id TEXT PRIMARY KEY,path TEXT); CREATE TABLE "
                       "instance_launch_overrides(instance_id TEXT PRIMARY KEY,overrides BLOB); INSERT INTO instances "
                       "VALUES('id1','custom'); INSERT INTO instances VALUES('id2','empty'); INSERT INTO "
                       "instance_launch_overrides VALUES('id1',jsonb('{\"memory\":8192,\"hooks\":{\"pre_launch\":\"echo existing\",\"post_exit\":\"echo "
                       "done\"},\"java\":\"ARM64\"}'));");
        fs::create_directories(root / "custom" / "profiles" / "custom");
        auto current = Modrinth::detect(root / "custom" / "profiles" / "custom", {modern});
        require(current.has_value(), "custom database discovery");
        require(!Modrinth::expandsHookVariables(*current), "without a migrations table the app version is unknown");
        {
            Modrinth::Database db(modern, true);
            db.exec("CREATE TABLE _sqlx_migrations(version BIGINT PRIMARY KEY); INSERT INTO _sqlx_migrations "
                    "VALUES(20260611120000),(20260723120000)");
            require(!Modrinth::expandsHookVariables(*current), "0.17.3 has the current schema but does not expand");
            db.exec("INSERT INTO _sqlx_migrations VALUES(20260805120000)");
        }
        require(Modrinth::expandsHookVariables(*current), "0.18.0 and later expand hook variables");
        {
            std::ofstream stale(root / "custom" / "app.db");
            stale << "not a database";
        }
        require(Modrinth::detect(root / "custom" / "profiles" / "custom", {modern}).has_value(),
                "stale adjacent database does not hide custom database");
        Modrinth::update(*current, base);
        {
            Modrinth::Database db(modern);
            auto j = Modrinth::Json::parse(
                scalar(db, "SELECT json(overrides) FROM instance_launch_overrides WHERE instance_id='id1'"));
            require(j["hooks"]["pre_launch"] == base && j["hooks"]["post_exit"] == "echo done" && j["memory"] == 8192 &&
                        j["java"] == "ARM64",
                    "overwrite the existing hook and preserve JSONB siblings");
            require(scalar(db, "PRAGMA journal_mode") == "wal", "preserve WAL mode");
        }
        Modrinth::update(*current, std::nullopt);
        {
            Modrinth::Database db(modern);
            auto j = Modrinth::Json::parse(
                scalar(db, "SELECT json(overrides) FROM instance_launch_overrides WHERE instance_id='id1'"));
            require(!j["hooks"].contains("pre_launch") && j["hooks"]["post_exit"] == "echo done", "current uninstall");
        }
        Modrinth::update({modern, "empty"}, base);
        Modrinth::update({modern, "empty"}, std::nullopt);
        {
            Modrinth::Database db(modern);
            require(scalar(db, "SELECT json(overrides) FROM instance_launch_overrides WHERE instance_id='id2'") == "{}",
                    "create missing overrides and clear empty hooks");
        }
        {
            Modrinth::Database db(modern, true);
            db.exec("UPDATE instance_launch_overrides SET overrides=jsonb('{\"hooks\":[]}') WHERE instance_id='id1'");
        }
        rejects([&] { Modrinth::update(*current, base); }, "malformed hooks rejected");
        {
            Modrinth::Database db(modern);
            require(scalar(db, "SELECT json(overrides) FROM instance_launch_overrides WHERE instance_id='id1'") ==
                        "{\"hooks\":[]}",
                    "rollback on invalid overrides");
        }
        {
            Modrinth::Database lock(modern, true);
            lock.exec("BEGIN IMMEDIATE");
            rejects([&] { Modrinth::update({modern, "empty"}, base); }, "busy database fails without overwrite");
            lock.exec("ROLLBACK");
        }
        rejects([&] { Modrinth::Database db(root / "missing.db", true); }, "no accidental database creation");
        require(!fs::exists(root / "missing.db"), "missing database not created");
        fs::create_directories(root / "mcsr");
        {
            std::ofstream file(root / "mcsr" / "instance.json");
            file << R"({"lwjglVersion":{},"minecraftVersion":"1.16.1","displayName":"Ranked"})";
        }
        require(LauncherSupport::isMcsr(root / "mcsr"), "managed MCSR instance");
        fs::create_directories(root / "gd");
        std::ofstream(root / "gd" / "instance.json") << R"({"name":"Test","game_configuration":{"global_java_args":true}})";
        require(LauncherSupport::isGdLauncher(root / "gd") && !LauncherSupport::isMcsr(root / "gd"), "GDLauncher instance");
        std::ofstream(root / "gd" / "instance.json") << R"({"id":"1.16.1","launcher":{"name":"Test","version":"1"}})";
        require(!LauncherSupport::isGdLauncher(root / "gd") && !LauncherSupport::isGdLauncher(root / "mcsr"),
                "ATLauncher and MCSR instances are not GDLauncher ones");
        fs::remove_all(root);
        std::cout << "PASS: launcher detection, legacy/current Modrinth, Unicode/custom "
                     "paths, JSONB preservation, uninstall, hook overwrite, missing/locked/invalid databases\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << "; fixtures at " << root.u8string() << '\n';
        return 1;
    }
}
