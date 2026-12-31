package com.easyinject;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;

final class InstanceJson {
    /** Hides a command in ATLauncher's settings. An empty one stops the launch. */
    private static final String NO_COMMAND = "cmd /c exit 0";
    private static final String[] COMMANDS = { "preLaunchCommand", "postExitCommand", "wrapperCommand" };

    private static final Gson JSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping()
        .serializeNulls().setStrictness(Strictness.STRICT).create();

    static JsonObject parse(String text) {
        JsonElement root = JSON.fromJson(text, JsonElement.class);
        if (root == null || !root.isJsonObject()) throw new IllegalArgumentException("Instance JSON must be an object");
        JsonObject object = root.getAsJsonObject();
        if (object.has("launcher") && !object.get("launcher").isJsonObject()) {
            throw new IllegalArgumentException("Instance JSON launcher must be an object");
        }
        return object;
    }

    /** GDLauncher also has an instance.json, but ignores the hook that ATLauncher reads from it. */
    static boolean isGdLauncher(java.io.File instanceJson) {
        try {
            JsonElement root = JsonParser.parseString(new String(
                java.nio.file.Files.readAllBytes(instanceJson.toPath()), java.nio.charset.StandardCharsets.UTF_8));
            JsonElement game = root.getAsJsonObject().get("game_configuration");
            return game != null && game.isJsonObject();
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
    }

    /** A command of the instance or of the launcher's settings. Null: there is none, so that ATLauncher takes the next one. */
    private static String command(JsonObject settings, String name) {
        JsonElement command = settings == null ? null : settings.get(name);
        if (command == null || command.isJsonNull()) return null;
        if (!command.isJsonPrimitive() || !command.getAsJsonPrimitive().isString()) {
            throw new IllegalArgumentException(name + " must be a string");
        }
        return command.getAsString();
    }

    private static JsonObject launcher(JsonObject root) {
        return root.has("launcher") ? root.getAsJsonObject("launcher") : new JsonObject();
    }

    private static boolean enablesCommands(JsonObject launcher, JsonObject settings) {
        for (JsonObject from : new JsonObject[] { launcher, settings }) {
            JsonElement enabled = from == null ? null : from.get("enableCommands");
            if (enabled != null && !enabled.isJsonNull()) return enabled.getAsBoolean();
        }
        return false;
    }

    /** Whether ATLauncher runs commands for this instance. */
    static boolean hasActiveCommands(JsonObject root, JsonObject settings) {
        return enablesCommands(launcher(root), settings);
    }

    /** The one that ATLauncher uses now. settings is its configs/ATLauncher.json, or null. */
    static String activeWrapper(JsonObject root, JsonObject settings) {
        JsonObject launcher = launcher(root);
        if (!enablesCommands(launcher, settings)) return "";
        String own = command(launcher, "wrapperCommand");
        if (own == null) own = command(settings, "wrapperCommand");
        return own == null ? "" : own;
    }

    /** Whether ATLauncher starts this instance with our wrapper command. */
    static boolean usesWrapper(JsonObject root, JsonObject settings) {
        return WrapperCommand.containsInAtLauncher(activeWrapper(root, settings));
    }

    private static boolean hasWrapper(JsonObject launcher) {
        String wrapper = command(launcher, "wrapperCommand");
        return wrapper != null && WrapperCommand.containsInAtLauncher(wrapper);
    }

    /**
     * An installation turns the commands on. If the player has turned them off, their texts must not become active, so they
     * leave the file and uninstall needs a copy of it.
     */
    static boolean needsCopy(JsonObject root, JsonObject settings, boolean hasCopy) {
        JsonObject launcher = launcher(root);
        if (enablesCommands(launcher, settings) || hasCopy && hasWrapper(launcher)) return false;
        for (String name : COMMANDS) {
            if (command(launcher, name) != null || command(settings, name) != null) return true;
        }
        return false;
    }

    /** What an installation is about to replace. */
    static ReplacedCommand currentWrapper(JsonObject root, JsonObject settings) {
        JsonObject launcher = launcher(root);
        String command = command(launcher, "wrapperCommand");
        if (command == null) {
            // Only this instance has the commands of the launcher turned on. It stays so with a command of its own.
            String shared = enablesCommands(new JsonObject(), settings) ? "" : WrapperCommand.withoutInAtLauncher(activeWrapper(root, settings));
            return new ReplacedCommand(shared.isEmpty() ? null : shared, false);
        }
        String own = WrapperCommand.withoutInAtLauncher(command);
        boolean isOurs = own.isEmpty() && hasWrapper(launcher);
        return new ReplacedCommand(isOurs || !enablesCommands(launcher, settings) ? null : own, isOurs);
    }

    /** ATLauncher takes each command that the instance does not have from its own settings. */
    static String install(JsonObject root, JsonObject settings, String path, String brand) {
        JsonObject result = root.deepCopy();
        JsonObject launcher = launcher(result);
        if (!enablesCommands(launcher, settings)) {
            for (String name : new String[] { "preLaunchCommand", "postExitCommand" }) {
                if (command(launcher, name) != null) launcher.remove(name);
                if (command(settings, name) != null) launcher.addProperty(name, NO_COMMAND);
            }
        }
        launcher.addProperty("wrapperCommand", path);
        launcher.addProperty("enableCommands", true);
        // An older version turned the commands on for its own one.
        if (removeOldPreLaunch(launcher, brand) && command(settings, "preLaunchCommand") != null && !enablesCommands(new JsonObject(), settings)) {
            launcher.addProperty("preLaunchCommand", NO_COMMAND);
        }
        result.add("launcher", launcher);
        return write(result);
    }

    /**
     * before is the copy for which needsCopy asked, or null. replaced is the wrapper command that the instance had before the
     * installation, or null.
     */
    static String uninstall(JsonObject root, JsonObject settings, JsonObject before, String brand, String replaced) {
        JsonObject result = root.deepCopy();
        JsonObject launcher = launcher(result);
        boolean installed = hasWrapper(launcher);
        if (before != null && installed && hasOnlyOurCommands(launcher)) {
            restore(launcher, launcher(before), brand, replaced);
            return write(result);
        }
        if (installed) {
            String own = WrapperCommand.withoutInAtLauncher(command(launcher, "wrapperCommand"));
            if (own.isEmpty() && replaced != null) own = replaced;
            String general = activeWrapper(new JsonObject(), settings);
            // ATLauncher cannot start an instance whose command is an empty string.
            if (own.isEmpty() || own.equals(WrapperCommand.withoutInAtLauncher(general))) launcher.remove("wrapperCommand");
            else launcher.addProperty("wrapperCommand", own);
        }
        boolean hidden = NO_COMMAND.equals(command(launcher, "preLaunchCommand"));
        if ((removeOldPreLaunch(launcher, brand) || installed)
            && (hidden || !hasCommand(launcher, "preLaunchCommand")) && !hasCommand(launcher, "postExitCommand")
            && !hasCommand(launcher, "wrapperCommand")) {
            launcher.remove("enableCommands");
            if (hidden) launcher.remove("preLaunchCommand");
        }
        return write(result);
    }

    private static boolean hasOnlyOurCommands(JsonObject launcher) {
        for (String name : new String[] { "preLaunchCommand", "postExitCommand" }) {
            String command = command(launcher, name);
            if (command != null && !command.equals(NO_COMMAND)) return false;
        }
        return WrapperCommand.withoutInAtLauncher(command(launcher, "wrapperCommand")).isEmpty();
    }

    private static void restore(JsonObject launcher, JsonObject before, String brand, String replaced) {
        launcher.remove("enableCommands");
        if (before.has("enableCommands")) launcher.add("enableCommands", before.get("enableCommands"));
        for (String name : COMMANDS) {
            launcher.remove(name);
            if (before.has(name) && !NO_COMMAND.equals(command(before, name))) launcher.add(name, before.get(name));
        }
        removeOldPreLaunch(launcher, brand);
        if (!hasWrapper(launcher)) return;
        String own = WrapperCommand.withoutInAtLauncher(command(launcher, "wrapperCommand"));
        if (own.isEmpty() && replaced != null) own = replaced;
        if (own.isEmpty()) launcher.remove("wrapperCommand");
        else launcher.addProperty("wrapperCommand", own);
    }

    private static boolean removeOldPreLaunch(JsonObject launcher, String brand) {
        String command = command(launcher, "preLaunchCommand");
        return command != null && WrapperCommand.isOldPreLaunch(command, brand, false) && launcher.remove("preLaunchCommand") != null;
    }

    private static String write(JsonObject root) {
        return JSON.toJson(root) + System.lineSeparator();
    }

    private static boolean hasCommand(JsonObject launcher, String name) {
        JsonElement command = launcher.get(name);
        return command != null && command.isJsonPrimitive() && !command.getAsString().trim().isEmpty();
    }
}
