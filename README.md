<img src="app/AppScope/resources/base/media/app_icon.png" width="72" alt="Harmony Sync">

# Harmony Sync

[![Host checks](https://github.com/opusceo/harmony-sync/actions/workflows/host.yml/badge.svg?branch=main)](https://github.com/opusceo/harmony-sync/actions/workflows/host.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![AtomGit mirror](https://img.shields.io/badge/mirror-AtomGit-c71d23)](https://atomgit.com/gcw_NydHJIdP/harmony-sync)

[简体中文](README.zh-CN.md) · [Tester guide](docs/beta/EN.md) · [Česky](docs/beta/CS.md) · [Contributing](CONTRIBUTING.md)

Back up one folder from a HarmonyOS phone to your computer over local Wi-Fi. Harmony Sync implements the [Syncthing Block Exchange Protocol](https://docs.syncthing.net/specs/bep-v1.html) in ArkTS. Files travel directly to your Syncthing peer without a cloud storage service or an embedded Go runtime.

**0.0.1 · Closed beta candidate.** We are looking for one or two volunteers with a physical HarmonyOS NEXT phone and a computer running Syncthing 1.27.2 or 2.1.2. The unsigned build targets OpenHarmony API 23 on ARM64. Installation on Huawei phones is unverified. There is no public installer.

[Volunteer through GitHub Issues](https://github.com/opusceo/harmony-sync/issues/new?template=volunteer.md). Share only your phone model and OS version. Wait for a private invitation before testing.

<p>
  <img src="docs/screenshots/backup-en.jpeg" width="245" alt="Backup before folder selection">
  <img src="docs/screenshots/settings-en.jpeg" width="245" alt="Language and beta settings">
</p>

_OpenHarmony API 23 emulator · Isolated lab build · No folder selected_

## How it works

1. Open **Backup → Set up computer**. Discovery can fill in connection details. Compare the full device ID with the computer before pairing. The client pins the TLS certificate.
2. Share a dedicated, empty Receive Only folder with just the phone. Select a folder of disposable test files on the phone.
3. Start the backup manually. Keep the app in the foreground. Verify file sizes and SHA-256 on the computer before treating the transfer as complete.

Use test copies only. Subfolders, encrypted folders, reverse sync, relays and scheduled transfers are outside this beta. The catalog retains up to 16 generations including some abandoned attempts. English is the default. Czech and Simplified Chinese are available in Settings. Some backup summaries fall back to English.

## What has been tested

| Environment | Evidence |
| --- | --- |
| Development computer | 191 Python contract tests and separate Node.js host tests with platform substitutes |
| Earlier x86_64 emulator lab build | Synthetic file transfers to both supported Syncthing versions, certificate mismatch rejection and restart scenarios |
| Physical phone | Installation, native picker, persistent folder access after reboot and end-to-end backup still need verification |

## Development

[Build and test](CONTRIBUTING.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md)

The shared core is in [app/core](app/core), the phone UI in [app/entry_prod](app/entry_prod) and lab probes in [app/entry](app/entry). The default build is a lab product. Use the prod target for the phone UI.

Independent project. Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
