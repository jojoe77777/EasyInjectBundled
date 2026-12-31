# EasyInjectBundled

EasyInjectBundled packages configured DLLs into complete Java and native Windows installers. Both installers put the DLLs and `toolscreen-wrapper.exe` into one folder of the player and set that program as the wrapper command of an instance. It then runs `prelaunch.txt`, looks for an update and starts the game with the DLLs. Setups of older versions, whose pre-launch command starts a watcher that injects the DLLs, keep working.

## Build prerequisites

- JDK 8 or newer and Maven 3.8 or newer for JARs.
- CMake 3.20 or newer, Visual Studio 2022 with the C++ workload, and a Windows SDK for EXEs.
- PowerShell for packaging inspection tests.

Configure `brand.name`, `brand.version`, and update URLs in `branding.properties`. Universal installers require `liblogger_x64.dll` and `liblogger_arm64.dll` in `src/main/resources/dlls`, plus `Toolscreen_x64.dll` and `Toolscreen_arm64.dll` in `custom-dlls`. Other custom DLL and Vulkan support files also belong in `custom-dlls`. `custom-wrapper/toolscreen-wrapper.exe` is the x64 wrapper from the Toolscreen repository, which also starts ARM64 Java. The native installer contains the DLLs compressed (`exe/compress-payload.ps1`) and unpacks them with the Compression API of Windows 8 and later.

Both architectures are packaged into each installer, and an installation writes both. For setups with the old pre-launch command, EasyInject extracts only the payload matching the JVM architecture, installs the selected Toolscreen payload as `Toolscreen.dll`, and uses its matching `liblogger_<arch>.dll`. Both Windows x86-64 and ARM64 SQLite JNI libraries remain in the JARs for the same reason.

### macOS

The installer JARs also work on macOS when `custom-macos/Toolscreen-macos.zip` exists at build time. It is the macOS package of Toolscreen (`Toolscreen-<version>-macos.zip`), whose `Toolscreen.app` is the installer there. The JAR unpacks it to a temporary folder and starts it for the folder that the JAR is in. Without the file, the JAR shows an error on macOS.

## Native installer capabilities

The native compatibility and reduced-heuristics EXEs support the JAR installer's
launcher workflows without requiring Java to run the installer:

| Launcher | Native setup behavior |
| --- | --- |
| Prism / MultiMC | Set the wrapper command in `[General]`, and copy the commands from the launcher settings if the instance used those; restart the launcher after setup |
| ATLauncher | Wait for the launcher to close and set the wrapper command in its launcher JSON settings |
| Modrinth | Detect default/custom profile directories, set the wrapper hook in legacy or current SQLite/JSONB settings, preserve unrelated overrides, and refuse sandboxed instances, which Modrinth App does not start with a wrapper |
| MCSR Launcher | Detect managed instances before copying files and direct the user to the launcher's built-in ToolScreen option |

The installer replaces the whole wrapper command with its own. It keeps one that the instance had in the file
`wrapper-command.before-toolscreen`, from which the uninstallation brings it back. It removes the
pre-launch command of older versions and leaves any other pre-launch command alone. If the player has turned the commands off in ATLauncher, the installation hides them and keeps the old file as
`instance.json.before-toolscreen`, from which the uninstallation restores them. The shared code for this is in `common/wrapper_command.h`, `common/replaced_command.h`, `common/instance_cfg.h`, `common/instance_json.h` and
`common/modrinth.h`; the JAR writes the same values.

## The wrapper folder

`%USERPROFILE%\.config\<brand>\dlls\wrapper` belongs to all instances:

| File | |
| --- | --- |
| `toolscreen-wrapper.exe` | The wrapper command of the launchers |
| `<brand>.exe` or `<brand>.jar` | A copy of the installer that installed last |
| `x64`, `arm64` | `Toolscreen.dll`, `liblogger_<arch>.dll` and the Vulkan layer manifest |
| `run\<process id of the wrapper>` | The files of one launch, such as a downloaded update. The wrapper deletes it before the game starts |
| `no-update-check` | Create this file to turn the update check off. `TOOLSCREEN_NO_UPDATE=1` does the same |

The wrapper starts the copy of the installer with two options, which are not for players:

- `--before-launch <process id>` runs `prelaunch.txt` of the instance and asks about an update. It ends with 0 to go on, with
  20 if an update is in `run\<process id>\update`, and with 21 if a line of `prelaunch.txt` failed, which stops the launch. In
  Modrinth App, which ends a launch after 120 seconds, `prelaunch.txt`, the question and the download have 90 seconds
  together. With less than 20 seconds left after `prelaunch.txt`, it does not look for an update.
- `--install-files` puts the bundled files and the program itself into the folder and shows no window. A running EXE or a
  loaded DLL is renamed to `<name>.old-<number>`, and a later installation deletes it. If a file cannot be replaced, all files
  stay as they were.

If you share an instance, the other player has to run the installer in it too, or has to remove the wrapper command. If you
delete `%USERPROFILE%\.config\<brand>`, run the installer again for one instance.

Modrinth database access uses the vendored, statically linked SQLite library.
It does not require a SQLite executable, DLL, or JVM.

## Running your own commands before launch

The pre-launch command of the launcher is free for your own command. You can also add
commands to `prelaunch.txt` in the instance folder, one per line. The installer
creates an empty file if there isn't one. Both the JAR and the EXE run the lines in
order from the instance folder before checking for updates, skip blank lines and lines
starting with `#`, `;`, or `//`, and stop the launch if a command fails. No launch
argument can add commands.

The legacy lite native frontend shares these launcher features and also offers
uninstall. Its omission of automatic Defender configuration is intentional.

## Native watcher

Only setups with the pre-launch command of older versions (`--prelaunch`) and MCSR Launcher use the watcher. Where the
instance has the wrapper command too, `--prelaunch` does nothing. The native watcher recognizes vanilla, Fabric, Quilt, Forge, Prism and MultiMC
entry points and still verifies the target instance directory and leaf JVM before
injection. One x64 EXE serves both architectures: on ARM64 Windows 11 it runs
under emulation, reads the JVM's machine type, and injects the matching DLLs. For
a native ARM64 JVM it resolves `LoadLibraryW` from the target's own `kernel32.dll`
exports, because the emulated installer's copy is not callable there.

Run the normal full build from a Developer PowerShell or Command Prompt:

```bat
build.bat
```

The equivalent individual commands are:

```powershell
mvn clean package
cmake -S exe -B exe/build -A x64
cmake --build exe/build --config Release --parallel
cmake -S toolscreen-installer-exe -B toolscreen-installer-exe/build -A x64
cmake --build toolscreen-installer-exe/build --config Release --parallel
ctest --test-dir exe/build -C Release --output-on-failure
```

The Maven package lifecycle builds the compatibility installer JAR, the reduced-heuristics installer JAR, and the existing downloader JAR. To build only one JAR module, use `mvn -pl compatibility-variant package` or `mvn -pl :jar_reduced_av_heuristics package`. The existing native target remains `EasyInjectExe`; the additional native target is `installer_exe_reduced_av_heuristics`.

## Installer variants

For brand `Toolscreen` and version `1.5.0`, a full build produces:

- `target/Toolscreen-1.5.0-double-click-me.jar` (existing compatibility JAR)
- `target/Toolscreen-1.5.0-double-click-me-reduced-av-heuristics.jar`
- `target/toolscreen-downloader.jar` (existing compatibility downloader)
- `target/EasyInjectBundled-1.0.jar` and `target/EasyInjectBundled-1.0-toolscreen-downloader.jar` (existing Maven-coordinate outputs)
- `exe/build/Release/Toolscreen-1.5.0-double-click-me.exe` (existing compatibility EXE)
- `exe/build/Release/Toolscreen-1.5.0-double-click-me-reduced-av-heuristics.exe`
- `toolscreen-installer-exe/build/Release/toolscreen-downloader.exe` (existing compatibility downloader)

The compatibility filenames, Maven package behavior, `EasyInjectExe` target, stable installed names (`<brand>.jar` and `<brand>.exe`), configuration locations, file formats, and runtime policy are unchanged. An EXE or JAR in the instance folder is only replaced if a setup of an older version has one there.

The reduced-heuristics artifacts are complete installers, not downloaders. They retain DLL/support-resource extraction; the `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread` → `LoadLibraryW` injection sequence; Prism, MultiMC, ATLauncher, MCSRLauncher, and Modrinth integration; `prelaunch.txt` commands; watcher startup; updates; prompts and exit semantics; and uninstall. The difference is a compile-time security policy:

- Injection requests only `PROCESS_CREATE_THREAD`, `PROCESS_QUERY_INFORMATION`, `PROCESS_VM_OPERATION`, `PROCESS_VM_WRITE`, and `PROCESS_VM_READ`.
- Only the exact persistent `<config>/<brand>/dlls` directory can be proposed for a Defender exclusion. This is now the same in the compatibility variant.
- The elevated helper validates that exact directory, uses `Add-MpPreference`, verifies the resulting preference, and reports failure.
- Compatibility-only Defender registry mutation and PowerShell execution-policy bypass code is removed before the reduced Java source is compiled and is excluded by the native compile definition `EASYINJECT_REDUCED_AV_HEURISTICS=1`.

DLL injection remains behavior commonly associated with malware. The reduced policy can lower avoidable heuristic signals, but antivirus detections are still possible and no detection count or clean result is guaranteed.

## Update and downloader selection

Each installer embeds its variant identity. The updater first requests the exact canonical release name for its own variant and remote version, then uses the legacy `update.assetNameRegex`, stable filename, and extension fallbacks. Selection therefore does not depend on GitHub asset order. Branding files without a variant property remain compatibility builds, and releases containing only the historical compatibility asset continue to work through the fallback.

The Java and native downloader artifacts are compatibility downloaders. They prefer the exact compatibility release filename before broad fallback and are not duplicated for the reduced variant.

## Tests and artifact inspection

Run Java regression tests for both compile-time policies with:

```powershell
mvn clean test
```

After packaging and native compilation, run:

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests/verify-packaging.ps1 `
  -RepositoryRoot . `
  -CompatibilityExe exe/build/Release/Toolscreen-1.5.0-double-click-me.exe `
  -ReducedExe exe/build/Release/Toolscreen-1.5.0-double-click-me-reduced-av-heuristics.exe
ctest --test-dir exe/build -C Release --output-on-failure
```

The inspection verifies names, manifests, embedded DLL/support resources, exact variant selection policy, EXE metadata parity, required injection APIs, and absence of compatibility-owned `PROCESS_ALL_ACCESS`, registry-mutation, installer-exclusion, and execution-policy-bypass code. JNA itself defines a general-purpose `PROCESS_ALL_ACCESS` constant in its third-party `WinNT` API class; EasyInject-owned reduced classes neither declare nor use it.

## Downstream signing and publishing

The reduced artifacts use the same ordinary JAR/PE formats, branding resource, icon, and metadata as their compatibility counterparts and can be passed to the existing SignPath workflow without repackaging. The downstream ToolScreen workflow must add two explicit inputs/output records using the canonical reduced filenames, sign the reduced JAR and EXE with the same policies as the existing artifacts, verify the signed outputs retain those exact names and embedded resources, and publish all compatibility and reduced artifacts together. Release/update matching must use exact names rather than a first-match wildcard. Unsigned local builds should not be uploaded to VirusTotal; compare detections only after downstream signing.

## Launcher setup

Place an installer in the instance folder and double-click it. For a manual setup, install one instance that way and use the same wrapper command for the others (**Settings → Custom Commands** in Prism and MultiMC):

```text
"C:/Users/<name>/.config/<brand>/dlls/wrapper/toolscreen-wrapper.exe"
```

## Font

The installer windows use [Figtree](https://github.com/erikdkennedy/figtree), Copyright 2022 The Figtree Project Authors, under the [SIL Open Font License 1.1](fonts/OFL.txt).
