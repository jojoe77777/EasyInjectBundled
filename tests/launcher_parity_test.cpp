#include "../common/launcher_support.h"
#include "../common/instance_cfg.h"
#include "../common/modrinth.h"
#include "../common/wrapper_install.h"
#include <iostream>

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

static const std::string BRAND = "Toolscreen", WRAPPER = "C:/Users/me/.config/toolscreen/dlls/wrapper/toolscreen-wrapper.exe",
                         QUOTED = "\"" + WRAPPER + "\"", OLD = "\"$INST_DIR/Toolscreen.exe\" --prelaunch";

static void testInstanceJson() {
    using InstanceJson::Json;
    const auto install = [](const std::string &text, const std::string &general = "{}") {
        return Json::parse(InstanceJson::install(InstanceJson::parse(text), Json::parse(general), WRAPPER, BRAND));
    };
    const auto uninstall = [](const Json &root, const std::string &general = "{}", const std::string &before = "null",
                              const std::optional<std::string> &replaced = {}) {
        return Json::parse(InstanceJson::uninstall(root, Json::parse(general), BRAND, Json::parse(before), replaced));
    };
    const auto usesWrapper = [](const std::string &text, const std::string &general = "{}") {
        return InstanceJson::usesWrapper(InstanceJson::parse(text), Json::parse(general));
    };
    const auto wrapper = [](const Json &root) { return root["launcher"]["wrapperCommand"].get<std::string>(); };
    for (const auto *text : {R"({"id":"1.16.1"})", R"({"id":"1.16.1","launcher":{}})",
                             R"({"id":"1.16.1","launcher":{"wrapperCommand":null,"enableCommands":null}})"}) {
        const auto root = install(text);
        require(wrapper(root) == WRAPPER && root["launcher"]["enableCommands"] == true && usesWrapper(root.dump()), "ATLauncher install");
        require(install(root.dump()) == root, "ATLauncher reinstall");
        const auto removed = uninstall(root);
        require(removed["launcher"].empty() && removed["id"] == "1.16.1", "ATLauncher uninstall");
    }
    const auto upgraded = install(R"({"launcher":{"preLaunchCommand":"\"$INST_DIR/Toolscreen.exe\" --prelaunch","enableCommands":true}})");
    require(!upgraded["launcher"].contains("preLaunchCommand") && wrapper(upgraded) == WRAPPER, "ATLauncher upgrade");
    require(uninstall(InstanceJson::parse(R"({"launcher":{"preLaunchCommand":"\"$INST_JAVA\" -jar \"$INST_DIR/Toolscreen.jar\"","enableCommands":true}})"))["launcher"].empty(),
            "ATLauncher uninstall of an old setup");

    const auto own = install(R"({"launcher":{"preLaunchCommand":"run","enableCommands":true,"wrapperCommand":"a %command% b","postExitCommand":"x"}})");
    require(wrapper(own) == WRAPPER && own["launcher"]["preLaunchCommand"] == "run", "ATLauncher replaces only the wrapper command");
    const auto kept = uninstall(own, "{}", "null", "a %command% b");
    require(wrapper(kept) == "a %command% b" && kept["launcher"]["enableCommands"] == true && kept["launcher"]["postExitCommand"] == "x",
            "ATLauncher uninstall brings the wrapper command back");
    auto older = own;
    older["launcher"]["wrapperCommand"] = "a " + WRAPPER + " %command% b";
    require(install(older.dump()) == own && wrapper(uninstall(older)) == "a %command% b", "an older version added ours in ATLauncher");
    const std::string general = R"({"enableCommands":true,"wrapperCommand":"general","preLaunchCommand":"y"})";
    const auto current = [](const std::string &launcher, const std::string &settings = "{}") {
        const auto found = InstanceJson::currentWrapper(InstanceJson::parse(R"({"launcher":)" + launcher + "}"), Json::parse(settings));
        return found.isOurs ? "ours" : found.own.value_or("-");
    };
    require(current(older["launcher"].dump()) == "a %command% b" && current(own["launcher"].dump()) == "ours" && current("{}") == "-" &&
                current(R"({"wrapperCommand":"x"})") == "-" && current(R"({"wrapperCommand":"x"})", R"({"enableCommands":true})") == "x" &&
                current(R"({"enableCommands":true})", R"({"enableCommands":false,"wrapperCommand":"g"})") == "g" && current("{}", general) == "-" &&
                current(R"({"enableCommands":false,"wrapperCommand":")" + WRAPPER + "\"}") == "ours",
            "what is replaced in ATLauncher");

    const auto copied = install("{}", general);
    require(wrapper(copied) == WRAPPER && !copied["launcher"].contains("preLaunchCommand"), "ATLauncher copies no command of its settings");
    require(uninstall(copied, general)["launcher"].empty(), "ATLauncher uses the wrapper of its settings again");
    require(wrapper(install("{}", R"({"enableCommands":false,"wrapperCommand":"off"})")) == WRAPPER, "a wrapper that is turned off");
    require(wrapper(install(R"({"launcher":{"enableCommands":false,"wrapperCommand":"off"}})", general)) == WRAPPER, "turned off in the instance");
    require(!usesWrapper(R"({"launcher":{"enableCommands":false,"wrapperCommand":"/toolscreen-wrapper.exe"}})"), "a wrapper that is turned off is not used");
    const std::string ours = R"({"enableCommands":true,"wrapperCommand":"/toolscreen-wrapper.exe"})";
    require(usesWrapper("{}", ours) && usesWrapper(R"({"launcher":{"enableCommands":true}})", ours) && usesWrapper(R"({"launcher":{"wrapperCommand":null}})", ours),
            "the wrapper of the settings is used");
    require(!usesWrapper(R"({"launcher":{"enableCommands":false}})", ours) && !usesWrapper(R"({"launcher":{"wrapperCommand":"a"}})", ours) &&
                !usesWrapper("{}", R"({"enableCommands":false,"wrapperCommand":"/toolscreen-wrapper.exe"})"),
            "the instance hides the wrapper of the settings");

    // Commands that are turned off do not become active, and come back with the uninstallation. Their order can change.
    const auto sorted = [](const Json &json) { return nlohmann::json::parse(json.dump()); };
    const std::string off = R"({"enableCommands":false,"preLaunchCommand":"D:/gone.bat","wrapperCommand":"off"})";
    const std::string both = R"({"wrapperCommand":")" + WRAPPER + R"(","enableCommands":true})", hidden = R"({"preLaunchCommand":"cmd /c exit 0",)" + both.substr(1);
    for (const auto &[before, settings, launcher] : {
             std::tuple<std::string, std::string, std::string>("{}", off, hidden),
             {R"({"enableCommands":null,"postExitCommand":"x"})", off, hidden},
             {R"({"enableCommands":false,"preLaunchCommand":"D:/gone.bat","wrapperCommand":"mine","postExitCommand":"x"})", "{}", both},
             {R"({"enableCommands":false,"wrapperCommand":"mine"})", R"({"enableCommands":true,"preLaunchCommand":"y"})", hidden}}) {
        const auto old = R"({"launcher":)" + before + "}";
        require(InstanceJson::needsCopy(Json::parse(old), Json::parse(settings), false), "a copy of commands that are turned off");
        const auto root = install(old, settings);
        require(sorted(root["launcher"]) == nlohmann::json::parse(launcher), ("hide " + before).c_str());
        require(!InstanceJson::needsCopy(root, Json::parse(settings), true) && install(root.dump(), settings) == root, "reinstall with hidden commands");
        auto turnedOff = root;
        turnedOff["launcher"]["enableCommands"] = false;
        require(!InstanceJson::needsCopy(turnedOff, Json::parse(settings), true) && sorted(install(turnedOff.dump(), settings)) == sorted(root),
                "reinstall after the player turned the commands off");
        require(sorted(uninstall(root, settings, old)["launcher"]) == nlohmann::json::parse(before), ("restore " + before).c_str());
        auto changed = root;
        changed["launcher"]["postExitCommand"] = "new";
        const auto rest = uninstall(changed, settings, old)["launcher"];
        require(rest["postExitCommand"] == "new" && rest["enableCommands"] == true && !rest.contains("wrapperCommand") &&
                    rest.contains("preLaunchCommand") == root["launcher"].contains("preLaunchCommand"),
                "changed commands stay, and the hidden ones stay hidden");
    }
    require(uninstall(install(R"({"launcher":{"enableCommands":false,"preLaunchCommand":"C:/Toolscreen.exe --prelaunch"}})"), "{}",
                      R"({"launcher":{"enableCommands":false,"preLaunchCommand":"C:/Toolscreen.exe --prelaunch"}})")["launcher"].dump() == R"({"enableCommands":false})",
            "our old pre-launch command does not come back");
    require(!InstanceJson::needsCopy(Json::object(), Json::object(), false) && !InstanceJson::needsCopy(Json::object(), Json::parse(general), false), "no copy without a need");

    // The player installs with commands turned on, turns them off, and installs again.
    auto offLater = install(R"({"launcher":{"enableCommands":true,"preLaunchCommand":"P.bat","wrapperCommand":"mine"}})");
    offLater["launcher"]["enableCommands"] = false;
    require(InstanceJson::needsCopy(offLater, Json::object(), false), "a copy of commands that the player turned off later");
    require(sorted(uninstall(install(offLater.dump()), "{}", offLater.dump(), "mine")["launcher"]) ==
                nlohmann::json::parse(R"({"enableCommands":false,"preLaunchCommand":"P.bat","wrapperCommand":"mine"})"),
            "restore commands that the player turned off later");
    // Our old pre-launch command had hidden the one of the settings.
    const std::string offCommand = R"({"enableCommands":false,"preLaunchCommand":"D:/gone.bat"})";
    const auto old = install(R"({"launcher":{"enableCommands":true,"preLaunchCommand":"\"$INST_DIR/Toolscreen.exe\" --prelaunch"}})", offCommand);
    require(sorted(old["launcher"]) == nlohmann::json::parse(hidden) && uninstall(old, offCommand)["launcher"].empty(), "upgrade with commands that are turned off");
    const std::string same = R"({"launcher":{"enableCommands":true,"wrapperCommand":"off"}})";
    require(sorted(uninstall(install(same, off), off, "null", "off")) == nlohmann::json::parse(same), "the settings have the same wrapper, but it is turned off");
    require(wrapper(install(R"({"launcher":{"enableCommands":true,"wrapperCommand":"sh -c %\"command\"%"}})")) == WRAPPER, "a script in ATLauncher is replaced");
    require(uninstall(InstanceJson::parse(R"({"launcher":{"enableCommands":true}})"))["launcher"]["enableCommands"] == true,
            "ATLauncher uninstall without a command changes nothing");
}

static void testCommandPath(const std::filesystem::path &root) {
    using WrapperInstall::Limit;
    namespace fs = std::filesystem;
    const auto plain = root / "plain", spaces = root / L"with a space \u00c4", dollar = root / "a$b";
    for (const auto &folder : {plain, spaces, dollar})
        fs::create_directories(folder);
    require(WrapperInstall::commandPath(spaces, Limit::None) == spaces.generic_u8string() + "/toolscreen-wrapper.exe" &&
                WrapperInstall::commandPath(spaces, Limit::Dollar) == spaces.generic_u8string() + "/toolscreen-wrapper.exe",
            "a path without a problem is not changed");
    for (const auto &[folder, limit, character] : {std::tuple(spaces, Limit::Space, ' '), std::tuple(dollar, Limit::Dollar, '$')}) {
        try {
            const auto path = WrapperInstall::commandPath(folder, limit);
            require(path.find(character) == path.npos && WrapperCommand::contains(path) && fs::equivalent(fs::u8path(path).parent_path(), folder),
                    "the short path is the same folder");
            std::cout << "Short path: " << path << '\n';
        } catch (const WrapperCommand::Unsupported &error) {
            // Windows can be set to create no short names.
            using Problem = WrapperCommand::Unsupported::Problem;
            require(error.problem == (limit == Limit::Space ? Problem::Space : Problem::Dollar) && error.what() == folder.u8string(), "names the folder");
            std::cout << "No short path for " << folder.u8string() << '\n';
        }
    }
    rejects([&] { WrapperInstall::commandPath(root / "missing $", Limit::Dollar); }, "a folder without a short path");
}

// The JAR has to write the same.
static void printValues(const std::string &path) {
    const auto line = [&](const InstanceCfg::Lines &lines) { return InstanceCfg::install(lines, {}, path, BRAND)[1]; };
    std::cout << "Prism      " << line({"[General]", "ConfigVersion=1.2"}) << "\nMultiMC    " << line({"[General]"})
              << "\nATLauncher " << InstanceJson::Json(path).dump() << "\nModrinth   "
              << WrapperCommand::forPath(path) << '\n';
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

int main(int argc, char **) {
    if (argc > 1) {
        SetConsoleOutputCP(CP_UTF8);
        for (const auto *user : {"Test User", "\xd0\x9a\xd0\xb8\xd1\x80\xd0\xb8\xd0\xbb\xd0\xbb \xc3\x84\x31"})
            printValues("C:/Users/" + std::string(user) + "/.config/toolscreen/dlls/wrapper/toolscreen-wrapper.exe");
        return 0;
    }
    namespace fs = std::filesystem;
    auto root =
        fs::temp_directory_path() / (L"EasyInject parity \u914d\u7f6e " + std::to_wstring(GetCurrentProcessId()));
    try {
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
        testCommandPath(root / "paths");
        testRestartCommand(root / "restart");
        testInstanceRoot(root / "roots");
        fs::create_directories(root / "profiles" / "quoted ' profile" / "minecraft");
        auto old = root / "app.db";
        createDatabase(old, "CREATE TABLE settings(hook_wrapper TEXT); INSERT INTO settings VALUES(NULL); CREATE TABLE profiles("
                            "path TEXT PRIMARY KEY, override_hook_pre_launch TEXT, override_hook_wrapper TEXT, override_hook_post_exit TEXT, "
                            "memory INTEGER); INSERT INTO profiles VALUES('quoted '' profile',NULL,NULL,NULL,4096), ('other',"
                            "'echo sentinel','gamescope --',NULL,1234), ('upgrade','\"C:\\a b\\Toolscreen.exe\" --prelaunch',NULL,'bye',1)");
        auto profile = Modrinth::detect(root / "profiles" / "quoted ' profile" / "minecraft");
        require(profile.has_value(), "legacy profile and minecraft subdirectory detection");
        const auto hooks = [&](const char *path) {
            Modrinth::Database db(old);
            Modrinth::Statement query(db, "SELECT ifnull(override_hook_wrapper,'-')||'|'||ifnull(override_hook_pre_launch,'-')||'|'||"
                                          "ifnull(override_hook_post_exit,'-') FROM profiles WHERE path=?");
            query.bind(1, path);
            require(query.row(), "legacy row");
            return query.text(0);
        };
        const auto change = [&](const Modrinth::Profile &target, bool installs) {
            const auto folder = root / "replaced" / target.path;
            fs::create_directories(folder);
            Modrinth::update(target, folder, installs ? std::optional(WRAPPER) : std::nullopt, BRAND);
        };
        for (int i = 0; i < 2; ++i)
            change(*profile, true);
        require(hooks("quoted ' profile") == QUOTED + "|-|-" && hooks("other") == "gamescope --|echo sentinel|-", "legacy install");
        change(*profile, false);
        require(hooks("quoted ' profile") == "-|-|-", "legacy uninstall");
        change({old, "other"}, true);
        require(hooks("other") == QUOTED + "|echo sentinel|-", "legacy install replaces only the wrapper");
        change({old, "other"}, false);
        require(hooks("other") == "gamescope --|echo sentinel|-", "legacy uninstall brings the wrapper back");
        change({old, "upgrade"}, true);
        require(hooks("upgrade") == QUOTED + "|-|bye", "legacy upgrade");
        Modrinth::checkSandbox(*profile);
        rejects([&] { change({old, "missing"}, true); }, "missing profile rejected");
        // Current schema with JSONB and a custom profiles directory separate from app.db.
        auto modern = root / "settings" / "app.db";
        fs::create_directories(modern.parent_path());
        createDatabase(modern,
                       "PRAGMA journal_mode=WAL; CREATE TABLE settings(hook_wrapper TEXT, sandbox BLOB); INSERT INTO settings VALUES("
                       "'mangohud',jsonb('{\"mode\":\"never\"}')); CREATE TABLE instances(id TEXT PRIMARY KEY,path TEXT); CREATE TABLE "
                       "instance_launch_overrides(instance_id TEXT PRIMARY KEY,overrides BLOB); INSERT INTO instances "
                       "VALUES('id1','custom'),('id2','empty'),('id3','upgrade'); INSERT INTO instance_launch_overrides VALUES('id1',"
                       "jsonb('{\"memory\":8192,\"hooks\":{\"pre_launch\":\"echo existing\",\"wrapper\":\"game\\\\ scope -f\",\"post_exit\":\"echo "
                       "done\"},\"java\":\"ARM64\"}')),('id3',jsonb('{\"hooks\":{\"pre_launch\":\"\\\"$INST_DIR/Toolscreen.exe\\\" --prelaunch\"}}'));");
        fs::create_directories(root / "custom" / "profiles" / "custom");
        auto current = Modrinth::detect(root / "custom" / "profiles" / "custom", {modern});
        require(current.has_value(), "custom database discovery");
        {
            std::ofstream stale(root / "custom" / "app.db");
            stale << "not a database";
        }
        require(Modrinth::detect(root / "custom" / "profiles" / "custom", {modern}).has_value(),
                "stale adjacent database does not hide custom database");
        const auto overrides = [&](const std::string &id) {
            Modrinth::Database db(modern);
            return Modrinth::Json::parse(
                scalar(db, ("SELECT json(overrides) FROM instance_launch_overrides WHERE instance_id='" + id + "'").c_str()));
        };
        const auto before = overrides("id1");
        for (int i = 0; i < 2; ++i)
            change(*current, true);
        {
            const auto j = overrides("id1");
            require(j["hooks"]["wrapper"] == QUOTED && j["hooks"]["pre_launch"] == "echo existing" &&
                        j["hooks"]["post_exit"] == "echo done" && j["memory"] == 8192 && j["java"] == "ARM64",
                    "replace only the wrapper and preserve JSONB siblings");
            Modrinth::Database db(modern);
            require(scalar(db, "PRAGMA journal_mode") == "wal", "preserve WAL mode");
        }
        change(*current, false);
        require(overrides("id1") == before, "current uninstall");
        change({modern, "empty"}, true);
        require(overrides("id2")["hooks"]["wrapper"] == QUOTED, "ours hides the wrapper from the settings of the app");
        change({modern, "empty"}, false);
        require(overrides("id2").dump() == "{}", "create missing overrides and clear empty hooks");
        change({modern, "upgrade"}, true);
        require(overrides("id3").dump() == R"({"hooks":{"wrapper":"\")" + WRAPPER + R"(\""}})", "current upgrade");
        {
            Modrinth::Database db(modern, true);
            db.exec("UPDATE instance_launch_overrides SET overrides=jsonb('{\"hooks\":{\"wrapper\":\"\"}}') WHERE instance_id='id3'");
        }
        for (const bool installs : {true, false})
            change({modern, "upgrade"}, installs);
        require(overrides("id3").dump() == R"({"hooks":{"wrapper":""}})", "an empty hook hides the one of the settings");
        const auto isSandboxed = [&](const char *instance, const char *app) {
            Modrinth::Database db(modern, true);
            db.exec(("UPDATE settings SET sandbox=" + std::string(app)).c_str());
            db.exec(("UPDATE instance_launch_overrides SET overrides=jsonb_set(overrides,'$.sandbox',json('" + std::string(instance) +
                     "')) WHERE instance_id='id1'").c_str());
            try {
                Modrinth::checkSandbox(*current);
                return false;
            } catch (const WrapperCommand::Unsupported &error) {
                require(error.problem == WrapperCommand::Unsupported::Problem::Sandbox, "sandbox");
                return true;
            }
        };
        const char *never = R"(jsonb('{"mode":"never"}'))", *always = R"(jsonb('{"mode":"always"}'))", *unrecognized = R"(jsonb('{"mode":"unrecognized"}'))";
        require(!isSandboxed("{}", never) && !isSandboxed("{}", "NULL") && isSandboxed("{}", always) && isSandboxed("{}", unrecognized),
                "the sandbox setting of the app");
        require(isSandboxed(R"({"mode":"always"})", never) && isSandboxed(R"({"mode":"unrecognized"})", never) &&
                    !isSandboxed(R"({"mode":"never"})", always) && isSandboxed(R"({"mode":null,"allow_network":true})", always),
                "the instance's own sandbox setting wins");
        {
            Modrinth::Database db(modern, true);
            db.exec("UPDATE instance_launch_overrides SET overrides=jsonb('{\"hooks\":[]}') WHERE instance_id='id1'");
        }
        rejects([&] { change(*current, true); }, "malformed hooks rejected");
        require(overrides("id1").dump() == "{\"hooks\":[]}", "rollback on invalid overrides");
        {
            Modrinth::Database lock(modern, true);
            lock.exec("BEGIN IMMEDIATE");
            rejects([&] { change({modern, "empty"}, true); }, "busy database fails without overwrite");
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
        std::cout << "PASS: launcher detection, ATLauncher, short paths, legacy/current Modrinth, Unicode/custom "
                     "paths, JSONB preservation, uninstall, sandbox, missing/locked/invalid databases\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << "; fixtures at " << root.u8string() << '\n';
        return 1;
    }
}
