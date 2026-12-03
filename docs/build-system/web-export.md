# Web export

`mnvt build <project> --target web` (or `browser-wasm`) exports a 2D game as a static site. It runs in any browser
with WebGL 2 and WebAssembly, and any static web server can host it.

```bash
scripts\mnvt.cmd build samples/Platformer --target web --output Builds/web
cd Builds/web && python -m http.server 8080    # then open http://localhost:8080
```

The site must be served over https, or from `localhost`. Browsers allow Web Crypto, which checks the build's
signature, only there.

## What the build contains

```text
index.html, main.js          the page: a full-window canvas, a status line, the .NET start-up
mnvt-webgl.js, mnvt-web.js   the WebGL2 backend and the canvas window (see below)
mnvt-host.js                 signature checks through Web Crypto
_framework/                  .NET for WebAssembly, the engine and the game's code, trimmed
<Game>_Data/                 package.json, package.sig and the .mnvtpack packages
```

The host is `MNVTEngine.WebHost`, a .NET WebAssembly app. It is built per game with the game's modules only, from the
same generated bootstrap as the desktop host (`ModuleBootstrap`).

- **Rendering**: [WebGL2 backend](../graphics/webgl.md).
- **Window and input**: [web platform](../engine/web-platform.md). The browser drives the frame loop with
  `requestAnimationFrame`, through `GameApplication.RunAsync` and `IGameWindow.RunAsync`.
- **Game code**: compiled into the host, as in ahead-of-time builds. The generated `GameComponents` registers the
  components, and DLC code is compiled in too (`content.dlcCode`). A browser cannot load assemblies the trimmer did
  not see, so there is no code loading and no hot reload. Obfuscation keeps type names for the same reason.
- **Audio**: Web Audio (`WebAudioOutput`: a `ScriptProcessorNode` the mixer renders into, on the page's one thread). The browser keeps it suspended until the first touch, click or key press; on iOS the silent switch mutes it. Voice chat and microphones are not available.

## Content and trust

The host downloads `<Game>_Data/` into the in-memory file system, and the engine reads it from there as from a disk.

- **Signature.** .NET in the browser has no ECDSA, so the browser checks the manifest's signature with Web Crypto.
  The key is the one compiled into the host.
- **Packages.** The manifest pins each package's header hash, and the header covers every chunk's hash. So the
  packages are verified through the manifest, as on the desktop.
- **No encryption.** Packages are never encrypted for the browser. .NET there has no AES-GCM, and the key would ship
  in the page for anyone to read. The build turns `encrypt` off for this target.

## Limits

Modules a browser cannot run fail the build with `MNVB125`:

- `world.3d`, `particles.3d`, `physics.3d`, `terrain`: 3D needs the Vulkan backend.
- `browser*`: the embedded browser (CEF) is native code.
- `devtools`: ImGui is native code. Debug builds leave it out for this target.

`networking` works: browsers have no UDP, so `GalaxyClient.Connect(host, port)` connects over WebSocket instead
(`wss://host:port/`, `ws://` for this machine). The server listens for it with `GameServerOptions.WebSocketPort`
(plain ws; put a TLS proxy in front of it for wss). Galaxy's encryption runs in the browser on BouncyCastle's managed
P-256, HKDF and AES-GCM, so the protocol is the same as over UDP.

The validator also checks the site:

- `MNVB521`: a required file is missing.
- `MNVB522`: `_framework` holds desktop-only or native engine code, such as Vulkan, DebugUI, CEF or OpenAL.

`--run` does not run browser builds (`MNVB126`).

Other limits:

- **Memory.** The packages live in memory twice: as downloads, and in the in-memory file system.
- **Threads.** The game runs on one thread, the page's. Code that blocks on another thread, or starts one, fails.
- **Input.** There is no IME text composition. On touch screens a tap on the canvas opens the phone keyboard while a game UI text field is focused (`InputState.TextEntry`, a hidden `<input>` focused from the tap); keys that arrive without a `code` (soft keyboards) match by `key`.
