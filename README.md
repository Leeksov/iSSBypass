# iSSBypass

Jailbreak detection bypass for apps using [IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) (v2.3.0).

Version 1.1.2 hides exactly what IOSSecuritySuite checks — every list is copied from iSS's own source — and fixes hooks that silently did not apply on iOS 17.

## How it works

- **No inline hooks.** C functions are rebound in the GOT with fishhook, and ObjC methods are swizzled. No MSHookFunction, Substrate or ElleKit API is used, so function code in memory is never patched.
- **App images only.** GOT rebinds are applied only to images inside the app bundle (the main executable and embedded frameworks), where IOSSecuritySuite is linked. System libraries and other tweaks keep the real functions.
- **iOS 17 GOT writes.** `vm_protect()` on an app's `__DATA_CONST` fails there, and upstream fishhook skipped the slot silently. iSSBypass falls back to copying the page and remapping it.
- **Sandbox-readable preferences.** Preferences are stored in the jailbreak root (`jbroot()` or `/var/jb`), because sandboxed apps cannot read `/var/mobile/Library/Preferences`.

## What is hidden (IOSSecuritySuite 2.3.0)

| iSS check | Hook | List |
|---|---|---|
| Suspicious files / files can be opened / RE files | `stat`, `fopen`, `access`, `-fileExistsAtPath:`, `-isReadableFileAtPath:` | iSS paths, exact match |
| Restricted directories writeable | `statfs`, `statvfs`, `getfsstat` | `/` reported read-only |
| URL schemes | `-canOpenURL:` | undecimus, sileo, zbra, filza, dopamine, palera1n |
| Symbolic links | `-destinationOfSymbolicLinkAtPath:error:`, `-contentsOfDirectoryAtPath:error:` | `/var/jb`, iSS symlink paths, `/var/.jbroot-*` |
| DYLD (jailbreak + RE) | `_dyld_image_count`, `_dyld_get_image_name`, `_dyld_get_image_header`, `_dyld_get_image_vmaddr_slide` | iSS library lists; filtered and re-indexed |
| Suspicious ObjC classes | `objc_getClass` | ShadowRuleset, UnSub, Choicy, Liberty, FlyJB, ABypass, VnodeBypass, HideJB |
| Fork | `dlsym("fork")` | returns a fork that fails |
| Opened ports | `connect` to 127.0.0.1 | 27042, 4444, 22, 44 |
| Debugger / P_SELECT flag | `sysctl` KERN_PROC_PID | clears `P_TRACED`, `P_SELECT` |
| Proxy | `CFNetworkCopySystemProxySettings` | removes HTTPProxy, HTTPSProxy, `__SCOPED__` |

## Requirements

- iOS 14.0+
- arm64 / arm64e
- [Theos](https://theos.dev) build system
- Rootful, rootless, or RootHide jailbreak

## Build

```bash
make clean && make package
```

Build a specific package scheme:

```bash
make clean THEOS_PACKAGE_SCHEME= && make package THEOS_PACKAGE_SCHEME=          # rootful
make clean THEOS_PACKAGE_SCHEME=rootless && make package THEOS_PACKAGE_SCHEME=rootless
make clean THEOS_PACKAGE_SCHEME=roothide && make package THEOS_PACKAGE_SCHEME=roothide
```

With [Obscura](https://github.com/) obfuscation:

```bash
make clean && make package USE_OBSCURA=1
```

## Install

```bash
make install THEOS_DEVICE_IP=<device_ip>
```

## Usage

1. Open **Settings** → **iSSBypass**
2. Enable the global toggle
3. Select apps to bypass
4. Respring

## Preferences

- **Global toggle** — enable/disable bypass
- **All Apps** — search & toggle any app
- **User Apps / System Apps** — filtered lists
- **Respring** button

## Credits

- **Leeksov** — bypass & UI ([Telegram](https://t.me/leeksov_coding) · [GitHub](https://github.com/Leeksov))

## License

For personal use only. Do not redistribute.
