# Installer regression checks

Run the Java tests for both packaging variants from the repository root:

```powershell
mvn --batch-mode --no-transfer-progress test
```

Build and run the standalone native tests without needing bundled DLLs:

```powershell
cmake -S tests -B target/installer-tests -G "Visual Studio 17 2022" -A x64
cmake --build target/installer-tests --config Release
ctest --test-dir target/installer-tests -C Release --output-on-failure
```

For native ARM64 validation, configure a separate build directory with `-A ARM64`
and run all generated test EXEs on ARM64 Windows. Cross-compilation alone does
not test the Windows file and process APIs on the target architecture.

Coverage includes INI section placement and repair, compact/empty/malformed
ATLauncher JSON, unrelated settings, reinstall and uninstall, Unicode paths,
read-only files, failed atomic replacements, temporary-file cleanup, large
subprocess output, exit codes, and real subprocess timeouts. Windows-specific
Java I/O/process tests are skipped on other operating systems.

Native dialog tests use the actual installer UI on a separate, invisible desktop.
They close two consecutive dialogs with cross-thread Windows button messages and
fail with a bounded timeout if the modal message loop hangs. They also check that
Enter clicks the button that has the keyboard focus, also after the user switched
to another window and back, and that the progress window answers while its work runs.

The installer window test lays out the windows with the embedded Figtree fonts at 100, 125,
150 and 200 percent. It checks line breaks, margins, fonts for characters that Figtree lacks,
shortened paths, the text for each kind of failure, and the answers of the message box that
replaces a window. The other tests have no embedded fonts, so their windows use Segoe UI.

The launcher parity suite uses real SQLite databases, including both Modrinth
schemas, JSONB overrides, WAL mode, custom and Unicode paths, a held writer lock,
missing profiles, malformed overrides, and overwriting existing hooks. It verifies rollback
and preservation of unrelated settings during install, reinstall, and uninstall.

The three native frontend suites compile the actual compatibility, reduced, and
lite installer code. They exercise overwriting an existing command, reinstalling,
and the Modrinth install/uninstall dialogs on private desktops, and start real child
processes to verify `prelaunch.txt` quoting, command order, failure handling, and
that the removed `--run-prelaunch-chain` flags are ignored. They also run a full
update against a local HTTP server, replace a running EXE, start the watcher in
folders with Unicode names, and reinstall or move the instance while a watcher is
waiting. They run the installer in folders it cannot use and check that nothing is
copied there, match game folders through a junction, and uninstall while a stand-in launcher is open.
The stand-in has its own EXE name, so a real Prism or MultiMC is not closed. They leave
a stand-in for ATLauncher open, uninstall while `instance.cfg` is in use, and go through all
Windows Defender windows without changing an exclusion. The update
and reinstall tests briefly create the folders `EasyInject-update-test-<pid>` and
`EasyInjectBundled` in `%USERPROFILE%\.config`. These local tests do not claim to replace a live launcher/game test on ARM64.

The watcher game suites run the real watcher against copies of the test program named
`java.exe` that only wait, with two system DLLs as the payload. They cover an older game that
still runs, helper processes, a restarted game, files that change during the wait, a missing
DLL, 32-bit Java, a JAR watcher that takes over, and the log kept from the previous launch.
They briefly create the folder `EasyInject-watcher-test-<pid>` in `%USERPROFILE%\.config`.

After packaging, run `verify-packaging.ps1` against the compatibility and reduced
JARs/EXEs. Installer GUI validation should also use a backed-up instance: install,
reinstall, overwrite an existing external command, uninstall, and
launch through Prism. Verify fresh watcher, injector, Minecraft, and native
payload logs separately; an installer success dialog or successful DLL injection
alone does not establish that the payload initialized or rendered correctly.

Include a cold Minecraft launch that takes longer than 60 seconds to create its
window. Both native watchers must identify the matching leaf JVM and inject
before a window exists, rather than time out waiting for rendering to start.
