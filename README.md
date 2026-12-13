# sygic-unshittyfy

**Patch Sygic GPS Navigation & Maps for Android** (`com.sygic.aura`) to unlock native fps, full render resolution, the internal debug menu, smoother map rotation easing, patch skin (map colors) and to kill promo popups on startup. You might call it **Sygic Unshittifier**.

It's meant for **patching your own legitimately-purchased/licensed copy** for personal use, not for distributing patched APKs or bypassing any license/paywall check — **none of these patches touch licensing or entitlements.**

> **Installing the patched `.xapk`** needs an XAPK-aware installer — Android's own installer only handles single `.apk` files. [**Universal Installer**](https://f-droid.org/packages/app.pwhs.universalinstaller/) (F-Droid) is a good free option.

You can stil login with your account to access your license. Sygic seems to be fine with patched APKs as there was no code which for checks signature or hashes.

## Tested versions (arm64-v8a)

All patches were originally derived against **26.4.2-115708**, but the update-resistant search logic (see below) has been confirmed working on the following versions:

* [**26.7.2-123554**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.7.2-123554)
* [**26.6.2-121046**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.6.2-121046)
* [**26.6.1-120585**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.6.1-120585)
* [**26.5.5-119142**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.5.5-119142)
* [**26.5.4-118418**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.5.4-118418)
* [**26.4.3-116060**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.4.3-116060)
* [**26.4.2-115708**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.4.2-115708)
* [**26.4.1-114499**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.4.1-114499)
* [**26.3.2-112577**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.3.2-112577)
* [**26.2.0-108257**](https://apkpure.com/de/sygic-gps-navigation-maps-for-mobile/com.sygic.aura/download/26.2.0-108257)

> Other versions might work but haven't been tested.

## About
I highly prefer Sygic's approach to driver-centered usability and UI design over Google Maps and always liked the smooth navigation experience it provided. However, a few years ago (anything after Version 18, I guess) they removed the **Battery Management** feature, which allowed switching between *OPTIMIZED* and *PERFORMANCE* mode. What *OPTIMIZED* effectively does is constantly change the framerate of the natively rendered OpenGL view to **15fps** during slow movement and boost it to max (**60fps or 120fps**) during faster camera movements. In reality, this results in a noticeably choppy and inconsistent experience, which makes your high-end phone look like it can't handle simple navigation apps.

**I ABSOLUTELY HATED THIS.** I decide whether I want to save power! Also, my Android head unit in my car doesn't have a battery to save at all. It was absolutely idiotic to remove this feature from the UI while the embedded Sygic SDK core still has the option to enable *PERFORMANCE* mode. So I combined my reversing skills with Claude's superpowers to fix this bullshit.

While at it, I discovered more: on **high-res devices** like my Android tablet with a QHD screen, the map view was really blurry. Turns out, anything above 1080p is **rendered at 1080p and then upscaled**, making text hard to read. WTF?! Like my device can't handle its own display resolution or what?! So, let's fix this. And guess what, the result makes a hell of a visual difference while not impacting battery life at all!

Next, I noticed my old Sygic version had really **smooth navigation camera movements** while the new ones moved linearly and thus stopped abruptly at the end of the rotation. Maybe this was changed so it does not interfere with their stupid *optimized* fps bullshit. Well, after patching a tiny integer, it uses the built-in `decelerate` interpolation again, so no abrupt stops.

Another goal was to fix the **night mode map skin**, because it was too bright on my Android head unit and also hard to read (gray streets on gray background). So, feel free to recolor your maps as you wish. I added my custom night skin in the `skin_examples` folder — feel free to try it by replacing the relevant files.

Finally, I bought a lifetime license with live traffic ages ago. No, I don't want any subscriptions. I'd rather pay 100€ once than 20€ a year. So, fuck off with your **stupid promo popups** which take extra time to load while interrupting me from entering the destination I want to navigate to. Guess what `-N` does for you...

## What it does

`build_patched_xapk.py` takes an original `.xapk` (e.g. from APKPure) and produces a patched, re-signed `.xapk`, ready to install. Every patch is toggled independently via CLI flags:

| Flag | Effect |
|---|---|
| `-F`, `--fps-unlock` | `libsygic.so`: raises the `CSDKMapView` FPS-override default from `-10.0` to `+120.0`, switching the map renderer from throttled BALANCED mode to PERFORMANCE (native framerate). |
| `-D`, `--debug-menu` | `classes6.dex`: nops out the `FEATURE_DEBUG_MENU.isActive()` check in `SettingItemsManager`, unconditionally exposing the internal Debug/DevSettings/DevActions/Features/UiKit menu. |
| `-R`, `--native-res` | `classes6.dex`: raises `LowGL`'s 1080px render-surface cap to 32767 (both call sites), so the map renders at true device resolution instead of being upscaled on screens with a >1080px shorter side. |
| `-T CURVE`, `--turn-ease CURVE` | `libsygic.so`: Smooth the navigation-follow camera rotation. `CViewCamera::UpdateRotation`'s hardcoded interpolation curve (originally always Linear) becomes selectable — `linear`, `accelerate`, `decelerate`, `accel_decel`, `bounce` |
| `-N`, `--no-startup-promo` | `classes2.dex`: Disable the startup webview promo dialog by forcing `ModalManagerImpl.checkShowPromoDialog()` onto its own "nothing to show" path. That check has no license/premium gate at all, so it nags lifetime/premium accounts exactly like free ones. |
| `-P`, `--no-trackers` | Disable the bundled tracking/data-collection SDKs — see [No trackers](#no-trackers--p) below. Included in `--all`. |
| `-U`, `--no-fcd-upload` | `com.sygic.traffic`: stubs `TrafficDataSDKCommon.initialize()`, so Sygic's own floating-car-data collector never starts. It otherwise uploads your GPS trace plus cell IDs, signal levels and Wi-Fi BSSIDs/SSIDs (to an Azure Service Bus), subject to the in-app FCD consent. Live traffic *download* is unaffected. **Not included in `--all`.** |
| `-S DIR`, `--skins DIR` | Splices in any `.xml`/`.json` files under `DIR/assets/res/skin/` that differ from the originals — e.g. hand-edited night-mode map color tables. Defaults to `./skin_override` (see `extract_skins.py` below) and is applied automatically whenever that directory exists; pass `-S` explicitly only to point elsewhere. |
| `-L`, `--debug-licenses` | `classes6.dex`: makes `SettingItemsManager.J()` return its built "Licenses" debug-menu folder instead of discarding it (dead code, no flag gate). Requires `-D`. **Not included in `--all`** — the screen it exposes is permanently empty (unfinished ViewModel stub), so it's not actually useful. |
| `--all` | Apply all patches: `-F -D -R -N -P -T decelerate` |
| `-v`, `--verbose` | Print the full external commands (`java`, `zipalign`, `apksigner`) as they run. Off by default. |

Every patch verifies its target before writing anything, so a version mismatch fails safely instead of producing a broken build. Each one also searches fresh for whatever stays stable across versions (surrounding bytes, a field name, a debug string, which `classesN.dex` a class actually lives in) rather than trusting a fixed offset or path — but only applies the fix when that search is unambiguous.

If a target still can't be found, it's not fatal: run from a terminal, you're asked whether to skip just that patch and continue.

### No trackers (`-P`)

Sygic ships a pile of third-party tracking and data-collection SDKs. `-P` switches them off without touching anything the app needs to work:

| What | How it's disabled |
|---|---|
| **CellRebel** — crowdsourced network measurement (background speed/video tests via Ookla, public-IP lookups) | `CRMeasurementSDK.init()`/`startMeasuring()` stubbed |
| **umlaut / P3 Crowd SDK** (`sdk.network.CrowdSDK`, `hive.p3crowd.com`) — same idea, plus starts itself at boot | `CrowdSDK.init()` stubbed, its boot/app-update receivers disabled in the manifest |
| **Singular** — install attribution / marketing analytics | `SingularManagerImpl.singularStaticInit()` returns false, so the manager stays stopped |
| **Exponea / Bloomreach** — marketing customer-data platform (`sygic-api.infinario.com`) | `Exponea.init()` stubbed; every Exponea call the app makes is a guarded no-op afterwards |
| **Firebase Analytics, Crashlytics, Performance, Sessions** | Google's own manifest opt-out flags (`firebase_analytics_collection_deactivated`, …); `setCrashlyticsCollectionEnabled()` stubbed so the app can't turn Crashlytics back on |
| **Facebook SDK** — auto-logs installs/app opens to `graph.facebook.com` on startup | Facebook's own manifest flags: `AutoInitEnabled`, `AutoLogAppEventsEnabled`, `AdvertiserIDCollectionEnabled` = false. Facebook *login* still works. |

Sygic's own floating-car-data collector isn't part of `-P` — it's first-party and feeds Sygic's live traffic, so it has its own switch, `-U`.

Deliberately left alone: **AdMob** (Sygic only initializes it once the license has expired, so it's already dormant on a valid license — and forcing it off would strip ads from free users, i.e. a monetization change), and **FCM / Remote Config / Firebase Installations** (push messages and the server-side feature flags the app needs). SDKs a given version doesn't ship (CellRebel and Singular first appear in 26.6.x) are reported as "not in this version" and skipped.

Code stubs are an early `return` injected at the top of each entry point (the original body stays behind it); manifest changes are made directly in the binary `AndroidManifest.xml`, so no apktool round-trip and `resources.arsc` stays untouched.

> **APatch module users:** the bind-mount keeps your existing app data, so measurement jobs an *unpatched* install already scheduled can survive. Clear Sygic's app data once after switching (you'll need to log in and re-download maps).

## Requirements

- **Install:** Python 3 and Java (JRE) on `PATH`.
- **Optional install:** `zipalign`/`apksigner` (`sudo apt install zipalign apksigner` on Debian/Ubuntu, or your distro's equivalent) — used automatically from `PATH` if present, skipping the download below.
- **Downloaded automatically** into `./deps/` by `./fetch_tools.py` (or `make deps`), checksum-verified, skipping anything already available: [smali/baksmali](https://github.com/JesusFreke/smali) 2.5.2 + runtime deps from Maven Central (always, no OS package exists), and `zipalign`/`apksigner` as a fallback if not found above.
- **Your own signing keystore** — generate one with `./generate_keystore.sh` (see below), or `keytool -genkeypair ...` yourself. **Never commit this.**
- No `pip install` needed for anything — all four Python scripts are standard-library-only; `pyproject.toml`/`uv.lock` just let you `uv run script.py` if you prefer.

Override any tool location via `ZIPALIGN`/`APKSIGNER`/`SMALI_JAR`/`BAKSMALI_JAR`/`SMALI_LIBS_DIR` env vars; otherwise everything defaults to `./deps/` or `PATH` as above.

> **Tested on Linux only** but might work on other OS as well.

## Usage

### Makefile (quickest)

```sh
make
```

Place your unpatched Sygic `.xapk` in the current directory and run `make` (or `make XAPK=path/to/file.xapk`). Fetches whatever tools are missing, generates a keystore if needed, extracts skins for editing, and produces `<name>_patched.xapk`.

| Target | Runs |
|---|---|
| `make deps` | `fetch_tools.py` |
| `make keystore` | `generate_keystore.sh`, if `sygic-patcher.jks` doesn't exist yet |
| `make extract` | `extract_skins.py`, if `skin_override/` doesn't exist yet |
| `make patchall` | `deps`, then `build_patched_xapk.py <xapk> <name>_patched.xapk --all` (asks before overwriting an existing output) |
| `make module` | `patchall`, then `build_apatch_module.py` on its output — see [APatch module](#apatch-module-module) below |
| `make all` | `deps` + `extract` + `patchall` (pulls in `keystore` too) — the default, same as bare `make` |

`--all` is hardcoded here; for individual flags or a custom `-S` directory, use the scripts directly (below).

### Manual

**1. External tools**

```sh
./fetch_tools.py
```

Downloads smali/baksmali, and `zipalign`/`apksigner` if not already on `PATH`, into `./deps/` — skipping anything already available. Checksum-verified; `--force` to redo.

**2. Signing keystore**

```sh
./generate_keystore.sh
```

Creates `sygic-patcher.jks` (self-signed, password `changeit`) — doesn't need to be secret, just consistent across rebuilds so Android treats them as updates to the same app. `--help` lists the overridable options (identity fields, alias, password, etc.).

**3. Build**

```sh
./build_patched_xapk.py Sygic.xapk Sygic_patched.xapk --all
```

`--keystore`/`--ks-alias`/`--ks-pass` default to exactly what step 2 produces, so nothing else needs passing. Install the result the same way as the original — it replaces the existing install, since it's signed with your own cert.

**Skin edits (`-S`)**

```sh
./extract_skins.py Sygic.xapk
# edit skin_override/assets/res/skin/*.xml ...
./build_patched_xapk.py Sygic.xapk Sygic_patched.xapk --all
```

Both scripts default to `./skin_override`; pass a directory explicitly to either one for a different location. `extract_skins.py` won't overwrite existing files there unless you pass `--force`.

## APatch module (`module/`)

An alternative to reinstalling: `module/module.prop` + `module/service.sh` bind-mount patched APKs over the live install paths at boot (via [APatch](https://github.com/bmax121/APatch), a rooted Magisk-alternative), leaving the original Play Store install/signature untouched. The service script waits for `pm` to come up, resolves the installed paths via `pm path com.sygic.aura`, and bind-mounts your patched `base.apk` / `arm64_v8a` split over them.

```sh
python3 build_patched_xapk.py Sygic.xapk Sygic_patched.xapk --all
python3 build_apatch_module.py Sygic_patched.xapk
```

`build_apatch_module.py` takes it from there: pulls the patched base APK and `arm64_v8a` split out of the `.xapk`, renames the split to what `service.sh` expects, and zips them up with `module/module.prop` + `module/service.sh` into `Sygic_patched_apatch.zip` (defaults to `<input>_apatch.zip`; pass a second argument to override) — ready to flash as-is via APatch's module manager. Or just `make module`, which chains `patchall` into it automatically. The APK binaries aren't included in this repo — you generate them yourself.

## Why no patched APKs, skin files, or decompiled sources in this repo

This tool operates on Sygic's proprietary binary — redistributing patched APKs, extracted skin assets, or decompiled sources could violate law or user agreements. The repo only contains the patch logic (offsets, bytecode diffs, smali transforms) needed to reproduce the patches yourself against an unpatched APK.
