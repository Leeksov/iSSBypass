# iSSBypass

Jailbreak detection bypass for apps using [IOSSecuritySuite](https://github.com/nicklama/iOSSecuritySuite) (v2.2.0).

## Features

Bypasses all iSS detection vectors:

- **Jailbreak detection** — file existence, URL schemes, fork, writable dirs, symlinks, dyld inspection, ObjC classes
- **Debugger detection** — P_TRACED flag, parent PID
- **Reverse engineering tools** — Frida/Cycript port scanning, suspicious libraries
- **File system checks** — stat, fopen, access, statvfs, statfs
- **Runtime hook detection** — dladdr masking for injected libraries
- **Process hiding** — sysctl filtering
- **Environment masking** — DYLD_*, DOPAMINE, TROLLSTORE variables
- **Logging suppression** — os_log, asl_log

## Requirements

- iOS 14.0+
- arm64 / arm64e
- [Theos](https://theos.dev) build system
- Rootless jailbreak (Dopamine, etc.)

## Build

```bash
make clean && make package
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
- **Markuz** — legacy code ([Telegram](https://t.me/markuz_coding) · [GitHub](https://github.com/markuz777))

## License

For personal use only. Do not redistribute.
