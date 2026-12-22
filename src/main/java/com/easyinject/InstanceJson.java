package com.easyinject;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;

final class InstanceJson {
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

    static String preLaunchCommand(JsonObject root) {
        if (!root.has("launcher")) return null;
        JsonElement command = root.getAsJsonObject("launcher").get("preLaunchCommand");
        if (command == null || command.isJsonNull()) return null;
        if (!command.isJsonPrimitive() || !command.getAsJsonPrimitive().isString()) {
            throw new IllegalArgumentException("preLaunchCommand must be a string");
        }
        return command.getAsString();
    }

    /**
     * An empty command uninstalls. ATLauncher cannot start an instance whose command is an empty string, and
     * uses its global settings for keys that are missing.
     */
    static String update(JsonObject root, String command) {
        JsonObject result = root.deepCopy();
        boolean installing = command != null && !command.trim().isEmpty();
        if (installing && !result.has("launcher")) result.add("launcher", new JsonObject());
        if (result.has("launcher")) {
            JsonObject launcher = result.getAsJsonObject("launcher");
            if (installing) {
                launcher.addProperty("preLaunchCommand", command);
                launcher.addProperty("enableCommands", true);
            } else if (launcher.remove("preLaunchCommand") != null
                && !hasCommand(launcher, "postExitCommand") && !hasCommand(launcher, "wrapperCommand")) {
                launcher.remove("enableCommands");
            }
        }
        return JSON.toJson(result) + System.lineSeparator();
    }

    private static boolean hasCommand(JsonObject launcher, String name) {
        JsonElement command = launcher.get(name);
        return command != null && command.isJsonPrimitive() && !command.getAsString().trim().isEmpty();
    }
}
