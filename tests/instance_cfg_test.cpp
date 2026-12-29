#include "../common/instance_cfg.h"

#include <iostream>
#include <stdexcept>

using InstanceCfg::Lines;
static int cases = 0;

template <class T> static void check(const char* name, const T& actual, const T& expected) {
    ++cases;
    if (actual == expected) return;
    if constexpr (std::is_same_v<T, Lines>) {
        for (const auto& line : actual) std::cerr << "  " << line << '\n';
    } else {
        std::cerr << "  " << actual << '\n';
    }
    throw std::runtime_error(name);
}

static const std::string BRAND = "Toolscreen";
static const std::string PATH = "C:/Users/Test User/.config/toolscreen/dlls/wrapper/toolscreen-wrapper.exe";
static const std::string PLAIN = "WrapperCommand=\\\"" + PATH + "\\\"";
static const std::string QT = "WrapperCommand=\"\\\"" + PATH + "\\\"\"";
static const std::string OLD = "PreLaunchCommand=\\\"$INST_DIR/Toolscreen.exe\\\" --prelaunch";
static const std::string ENABLE = "OverrideCommands=true";
static const std::string VERSION = "ConfigVersion=1.2";

static Lines install(const Lines& lines, const Lines& launcher = {}) { return InstanceCfg::install(lines, launcher, PATH, BRAND); }
static Lines uninstall(const Lines& lines, const Lines& launcher = {}) { return InstanceCfg::uninstall(lines, launcher, BRAND); }

static void testCommands() {
    using namespace WrapperCommand;
    const std::string ours = "\"" + PATH + "\"";
    check("no command", with("", PATH), ours);
    check("ours is last", with(" gamescope -f -- ", PATH), "gamescope -f -- " + ours);
    for (const std::string old : {ours, std::string("D:\\old\\Toolscreen-Wrapper.EXE"), std::string("'C:\\a b\\toolscreen-wrapper.exe'"),
                                  std::string("\"C:\\\\a b\\\\toolscreen-wrapper.exe\""), ours + " " + ours}) {
        check("an older entry is replaced", with(old, PATH), ours);
        check("an older entry between others", with("a \"b  c\" " + old + " d", PATH), "a \"b  c\" d " + ours);
        check("ours is removed", without("a \"b  c\"  " + old), std::string("a \"b  c\""));
    }
    check("other files stay", without("C:/x/not-toolscreen-wrapper.exe toolscreen-wrapper.exe.bat"),
          std::string("C:/x/not-toolscreen-wrapper.exe toolscreen-wrapper.exe.bat"));
    check("POSIX escapes", without("My\\ Tool/a.exe C:/My\\ Tool/toolscreen-wrapper.exe \"x\\\"y\"", true), std::string("My\\ Tool/a.exe \"x\\\"y\""));

    const std::string path = "C:/Users/me/toolscreen-wrapper.exe";
    check("ATLauncher", withInAtLauncher("", path), path);
    check("ATLauncher appends", withInAtLauncher("a  b", path), "a b " + path);
    check("ATLauncher before %command%", withInAtLauncher("a %command% b", path), "a " + path + " %command% b");
    check("ATLauncher again", withInAtLauncher("a D:/x/toolscreen-wrapper.exe %command% b", path), "a " + path + " %command% b");
    check("ATLauncher with a quoted older entry", withInAtLauncher("a \"C:/x y/toolscreen-wrapper.exe\"", path), "a " + path);
    check("ATLauncher with an apostrophe", withoutInAtLauncher("C:/O'Neil/toolscreen-wrapper.exe %command% -b"), std::string("%command% -b"));
    for (const std::string own : {"D:/Bob's/run.exe", "D:/Bob's/run.exe -x 'a", "C:/O'Neil/w.exe %command%"}) {
        const std::string mine = "C:/O'Neil/toolscreen-wrapper.exe", once = withInAtLauncher(own, mine);
        check("ATLauncher twice with an apostrophe", withInAtLauncher(once, mine), once);
        check("ATLauncher keeps the apostrophe", withoutInAtLauncher(once), own);
    }
    check("ATLauncher with double quotes", withoutInAtLauncher("D:/a.exe \"C:/x y/toolscreen-wrapper.exe\" -k"), std::string("D:/a.exe -k"));
    bool isRefused = false;
    try {
        withInAtLauncher("sh -c %\"command\"%", path);
    } catch (const Unsupported& error) {
        isRefused = error.problem == Unsupported::Problem::Script;
    }
    check("one argument for the whole command", isRefused, true);

    for (const char* old : {"\"$INST_DIR/Toolscreen.exe\" --prelaunch", "\"$INST_DIR/toolscreen.EXE\"", "$INST_JAVA -jar Toolscreen-1.5.0-double-click-me.jar",
                            "\"$INST_JAVA\" -jar \"../.minecraft/Toolscreen.jar\"", "\"C:\\a b\\Toolscreen.exe\" --prelaunch --run-prelaunch-chain-hex 65"})
        check(old, isOurPreLaunch(old, BRAND), true);
    for (const char* other : {"", "echo hi", "run.bat Toolscreen.exe", "Toolscreen.bat", "$INST_JAVA -jar other.jar Toolscreen.jar", "C:/Toolscreen/run.exe"})
        check(other, isOurPreLaunch(other, BRAND), false);
}

static void testValues() {
    using namespace InstanceCfg;
    const std::string name = "C:/Users/\u041a\u0438\u0440\u0438\u043b\u043b \u00c41/x";
    check("Qt escapes", encodeQt(name), std::string("\"C:/Users/\\x41a\\x438\\x440\\x438\\x43b\\x43b \\xc4\\x31/x\""));
    check("a digit after an escaped digit", encodeQt("\u00c41a/a"), std::string("\"\\xc4\\x31\\x61/a\""));
    check("two halves", encodeQt("\U0001F600f"), std::string("\"\\xd83d\\xde00\\x66\""));
    for (const auto& text : {name, std::string("a \"b\" \\ c; d, e=\t\n\x01" "1"), std::string("\U0001F600 1"), std::string(" x ")})
        check("round trip", decodeQt(encodeQt(text)), text);
    check("unquoted", decodeQt("\\\"a b\\\" C:\\\\x ; comment"), std::string("\"a b\" C:\\x "));
    check("UTF-8 without escapes", decodeQt("\"\u00c4\""), std::string("\u00c4"));
    check("MultiMC", encodePlain("\"a#b\" C:\\x"), std::string("\\\"a\\#b\\\" C:\\\\x"));
    check("MultiMC reads", decodePlain("\\\"a\\#b\\\" C:\\\\x # comment"), std::string("\"a#b\" C:\\x"));
}

static void testInstall() {
    const Lines fresh = {"[General]", "name=1.16.1", "JavaRealArchitecture=aarch64", "", "[UI]", "layout=saved"};
    const Lines installed = {"[General]", PLAIN, ENABLE, "name=1.16.1", "JavaRealArchitecture=aarch64", "", "[UI]", "layout=saved"};
    check("fresh install", install(fresh), installed);
    check("reinstall is idempotent", install(installed), installed);
    check("uninstall gives back the commands of the launcher", uninstall(installed), fresh);
    check("uninstall without a command changes nothing", uninstall(fresh), fresh);
    check("nor does it for an override", uninstall({"[General]", ENABLE}), {"[General]", ENABLE});
    check("Prism", install({"[General]", VERSION, "name=x"}), {"[General]", QT, ENABLE, VERSION, "name=x"});
    check("Prism again", install({"[General]", QT, ENABLE, VERSION}), {"[General]", QT, ENABLE, VERSION});
    check("sectionless config", install({"name=legacy"}), {"[General]", PLAIN, ENABLE, "name=legacy"});
    check("missing General", install({"[UI]", "layout=saved"}), {"[General]", PLAIN, ENABLE, "[UI]", "layout=saved"});
    check("General after UI", install({"[UI]", "a=b", "[General]", "name=x"}), {"[UI]", "a=b", "[General]", PLAIN, ENABLE, "name=x"});
    check("empty config", install({}), {"[General]", PLAIN, ENABLE});
    check("BOM", install({"\xEF\xBB\xBF[General]", "; comment"}), {"\xEF\xBB\xBF[General]", PLAIN, ENABLE, "; comment"});
    check("sectionless BOM", install({"\xEF\xBB\xBFname=x"}), {"\xEF\xBB\xBF[General]", PLAIN, ENABLE, "name=x"});
    check("the old name of the override", install({"OverrideLaunchCmd=true", "PostExitCommand=a", "[General]"}),
          {"OverrideLaunchCmd=true", "PostExitCommand=a", "[General]", PLAIN});
}

static void testUpgrade() {
    check("the old command is replaced", install({"[General]", OLD, ENABLE, "name=x"}), {"[General]", PLAIN, ENABLE, "name=x"});
    check("in Prism's form", install({"[General]", VERSION, "PreLaunchCommand=\"\\\"$INST_DIR/Toolscreen.exe\\\" --prelaunch\"", ENABLE}),
          {"[General]", QT, VERSION, ENABLE});
    check("the command of the JAR", install({"[General]", R"(PreLaunchCommand=\"$INST_JAVA\" -jar \"../.minecraft/Toolscreen.jar\")", ENABLE}),
          {"[General]", PLAIN, ENABLE});
    check("uninstall of an old setup", uninstall({"[General]", OLD, ENABLE, "name=x"}), {"[General]", "name=x"});
    check("uninstall keeps the player's commands", uninstall({"[General]", OLD, ENABLE, "PostExitCommand=", "WrapperCommand=gamescope", "name=x"}),
          {"[General]", ENABLE, "PostExitCommand=", "WrapperCommand=gamescope", "name=x"});
    // The installer once wrote into the section that happened to be last.
    const Lines misplaced = {"[General]", "name=x", "[UI]", OLD, ENABLE, "layout=saved", "PreLaunchCommand=mine"};
    check("misplaced lines", install(misplaced), {"[General]", PLAIN, ENABLE, "name=x", "[UI]", "layout=saved", "PreLaunchCommand=mine"});
    check("uninstall of misplaced lines", uninstall(misplaced), {"[General]", "name=x", "[UI]", "layout=saved", "PreLaunchCommand=mine"});
}

static void testOwnCommands() {
    const Lines own = {"[General]", VERSION, ENABLE, "PreLaunchCommand=\"echo \\\"hi\\\"\"", "WrapperCommand=\"gamescope -f --\"", "PostExitCommand=bye"};
    const Lines installed = {"[General]", VERSION, ENABLE, "PreLaunchCommand=\"echo \\\"hi\\\"\"",
                             "WrapperCommand=\"gamescope -f -- \\\"" + PATH + "\\\"\"", "PostExitCommand=bye"};
    check("own commands stay", install(own), installed);
    check("own commands stay after a reinstall", install(installed), installed);
    check("own commands stay after the uninstall", uninstall(installed), own);
    check("Qt without quotes", install({"[General]", VERSION, ENABLE, "WrapperCommand=gamescope"}),
          {"[General]", VERSION, ENABLE, "WrapperCommand=\"gamescope \\\"" + PATH + "\\\"\""});
}

static void testLauncherCommands() {
    const Lines launcher = {"[General]", VERSION, "WrapperCommand=mangohud", "PreLaunchCommand=\"a \\xc4\"", "PostExitCommand="};
    const Lines fresh = {"[General]", "name=x", "WrapperCommand=unused", "PostExitCommand=unused", "OverrideCommands=false"};
    const Lines installed = install(fresh, launcher);
    check("the commands of the launcher are copied", installed,
          {"[General]", "PreLaunchCommand=a \u00c4", "name=x", "WrapperCommand=mangohud \\\"" + PATH + "\\\"", "PostExitCommand=", ENABLE});
    check("again", install(installed, launcher), installed);
    check("and removed", uninstall(installed, launcher), {"[General]", "name=x"});
    Lines changed = installed;
    changed[1] = "PreLaunchCommand=mine";
    check("changed commands stay", uninstall(changed, launcher),
          {"[General]", "PreLaunchCommand=mine", "name=x", "WrapperCommand=mangohud", "PostExitCommand=", ENABLE});
    // Without a line for a command, the launcher uses its own one even if the instance overrides the commands.
    check("an old setup used the launcher's wrapper", install({OLD, ENABLE}, launcher),
          {"[General]", "WrapperCommand=mangohud \\\"" + PATH + "\\\"", "PreLaunchCommand=a \u00c4", ENABLE});
    check("an empty line hides it", install({"[General]", ENABLE, "WrapperCommand="}, launcher), {"[General]", ENABLE, PLAIN});
    check("and still does after the uninstall", uninstall({"[General]", ENABLE, PLAIN}, launcher), {"[General]", ENABLE, "WrapperCommand="});
    check("our old command for all instances", install({"[General]"}, {OLD}), {"[General]", PLAIN, "PreLaunchCommand=", ENABLE});
}

static void testUsesWrapper() {
    using InstanceCfg::usesWrapper;
    check("used", usesWrapper(install({}), {}), true);
    check("turned off", usesWrapper({"[General]", QT, VERSION, "OverrideCommands=false"}, {}), false);
    check("another one", usesWrapper({"[General]", ENABLE, "WrapperCommand=gamescope"}, {}), false);
    const Lines launcher = {"[General]", VERSION, QT};
    check("the launcher's one", usesWrapper({"[General]", "name=x"}, launcher), true);
    check("the launcher's one in an old setup", usesWrapper({"[General]", OLD, ENABLE}, launcher), true);
    check("an empty line hides the launcher's one", usesWrapper({"[General]", OLD, ENABLE, "WrapperCommand="}, launcher), false);
    check("another one hides the launcher's one", usesWrapper({"[General]", ENABLE, "WrapperCommand=gamescope"}, launcher), false);
    check("a line that is turned off does not hide it", usesWrapper({"[General]", "WrapperCommand=gamescope"}, launcher), true);
}

int main() {
    try {
        testCommands();
        testValues();
        testInstall();
        testUpgrade();
        testOwnCommands();
        testLauncherCommands();
        testUsesWrapper();
        std::cout << cases << " instance.cfg and command cases passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Failed: " << error.what() << '\n';
        return 1;
    }
}
