# AegisJ Studio — desktop GUI

A single-window Swing front end for the obfuscator. No external dependencies: it uses only the
JDK, so it runs on the same JVMs as the CLI (HotSpot 21/25, OpenJ9 21, Liberica NIK 23).

## Build and run

```powershell
cd "C:\Users\SkibidiDario\Documents\Default Project\AegisJ"

# build the protector, then the GUI
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-gui.ps1

# launch
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run-gui.ps1
```

`scripts\build-gui.ps1 -SkipBuild` rebuilds only the GUI. It writes `build\aegisj-gui.jar` (thin,
launched with the recorded classpath) and `build\aegisj-studio.jar` (the protector JAR plus the
Studio classes). The Studio JAR needs no extra classpath:

```powershell
java -jar build\aegisj-studio.jar --help                       # CLI
java -cp build\aegisj-studio.jar com.aegisj.gui.AegisGui       # Studio
```

The GUI sources live in their own
tree (`gui/src/main/java`) and are **not** part of `scripts\build.ps1` or `scripts\verify.ps1`,
so the product build and the test registry are unaffected.

## What it does

- **Drag and drop** a JAR anywhere on the window, or click the drop zone to browse.
- **Output** path with a native save dialog; the default is `<input>-protected.jar` next to the
  input.
- **Profile** selector: `BALANCED`, `HARD`, `FORTRESS`.
- **Seed**: optional, pre-filled with a random 64-bit value; `Random` regenerates it.
- **Deployment secret**: required by FORTRESS, passed to the build as `-Daegisj.key`. It is
  never written to disk (it lives only in the temporary settings file, which is deleted by the
  OS).
- **Per-layer switches**: rename, trim, constants, control flow, virtualizer, traps, method
  extraction, access indirection, anti-tamper, bait, packager, structure hiding. They are
  applied **after** the profile, so a switch really switches a layer off instead of being
  reverted by the profile.
- **Live console** with colour-coded lines, and a result card with score, class count, artifact
  size and elapsed time.

## How it runs the protector

The UI never calls the obfuscator directly. It writes a temporary `.properties` file and starts
a child JVM:

```
java -cp <gui.jar; aegisj.jar; libs> com.aegisj.gui.Headless <settings>
```

`Headless` rebuilds the `Config` (profile first, then the switches), applies the secret and
calls `AegisJ.obfuscate`. A crash or an OOM therefore cannot take the window down, and
**Cancel** is a `destroyForcibly()` on the child. Paths are written with forward slashes
because `java.util.Properties` treats `\` as an escape.

## Render self-check (development)

`-Daegisj.gui.snapshot=<file.png>` paints the window into a PNG after it is shown and exits.
The check used during development:

```powershell
java "-Daegisj.gui.snapshot=$env:TEMP\gui-snap.png" -cp (Get-Content build\gui-cp.txt -Raw) com.aegisj.gui.AegisGui
powershell -NoProfile -ExecutionPolicy Bypass -File Temp\analyze-gui.ps1 -Path "$env:TEMP\gui-snap.png"
```

Expected: `1180x780`, title bar and footer `#0E1116`, drop zone `#1B222C`, ~500 distinct
sampled colours, and a four-digit count of light text pixels.

## Design notes

- Undecorated window with a custom title bar (drag to move, double-click to maximise), rounded
  corners through `Window.setShape`, and a bottom-right resize grip.
- Hand-painted components: rounded cards with a faint accent gradient, a gradient primary
  button, pill toggles, segmented profile control, custom scrollbars and a thin progress bar.
- Palette: background `#0E1116`, surface `#151A21`, raised `#1B222C`, accent `#7C9CFF` to
  `#9B7CFF`, success `#4ADE80`, warning `#FBBF24`, error `#F87171`.
- Fonts: `Segoe UI` with platform fallbacks; `Consolas` for the console.

## Limits

- The GUI is a launcher, not a second implementation: every behaviour and every limit of the
  CLI applies unchanged (`docs/LIMITATIONS.md`).
- The console shows the protector's own log. It does not stream a per-pass progress
  percentage, because the pipeline does not expose one.
