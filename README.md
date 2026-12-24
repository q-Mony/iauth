# `dev.idroid.ext.appleauth` — Apple Account & App Store Compatibility Package

Out-of-tree rootless Sileo `.deb` package for **iDroid** (`iOS 27.2.1` / `24B156`, `iPhone14,7` on arm64 Android) enabling standalone on-device Apple Account & iCloud sign-in (with 2FA), App Store storefront browsing, purchase authorization, and App Store `.ipa` download/installation without SEP, `fairplayd.H2`, or a tethered Mac.

> **Repository & License Hygiene**
> - Standalone out-of-tree repository (`idroid-apple-auth`), strictly separated from `tiann/iDroid`.
> - Clean-room code (`GPL-3.0-or-later`) linking MIT-licensed [`apple-auth`](https://github.com/apple-auth/apple-auth) `v0.1.3` (plus `patches/apple-auth-per-dsid.patch`), Apache-2.0 MbedTLS `3.6.2`, GPL-2.0-or-later Unicorn `2.1.1` (`aarch64` target only, strict W^X iOS `arm64`), and MIT-licensed [`WindySha/iOSStore`](https://github.com/WindySha/iOSStore/) (`core`/`emu`/`assets`/`sap` subset).
> - Contains **zero** Apple binaries in source or `.deb` (`AppleAccount_26A434` is extracted on demand directly from Apple's official `UniversalMac_27.0.1_26A434_Restore.ipsw` via authenticated AEA/APFS/dyld-cache HTTP Range requests, verified against its pinned SHA-256 digest `3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145`, and cached locally on device) and **zero** FairPlay DRM decryption / protection bypasses.

---

## Architecture

```mermaid
flowchart LR
  subgraph HostIOS["Booted iOS Guest (iDroid / /var/jb)"]
    LD["launchd"] --> DAEMON["idroid-anisetted<br/>127.0.0.1:6969<br/>(apple-auth v0.1.3 + MbedTLS 3.6.2)"]
    DAEMON <-->|"HTTPS (NSURLSession)"| APPLE["Apple Services<br/>gsa.apple.com / init/auth/buy.itunes.apple.com"]
    DAEMON <--> STATE["/var/jb/var/db/idroid-auth/<br/>identity.json, *_profile.bin"]

    TI["TweakInject.dylib<br/>DYLD_INTERPOSE:<br/>SecItemAdd/Update (akpu->cku)<br/>FairPlay Mach/XPC short-circuit"]
    AC["AuthCompat.dylib<br/>ObjC Compatibility Hooks:<br/>AuthKit / AA / CDP / MAD / AMS / Store"]
    TI -->|"dlopen by AuthCompat.plist"| AC

    AUTH["Auth Processes<br/>akd, accountsd, appleaccountd,<br/>cdpd, mobileactivationd, Preferences"]
    STORE["Store Processes<br/>AppStore, appstored, amsaccountsd,<br/>itunesstored, storekitd, ..."]
    AUTH --- AC
    STORE --- AC
    AC <-->|"POSIX HTTP<br/>127.0.0.1:6969"| DAEMON
  end
```

### Components

| Installed Path | Source | Role |
| --- | --- | --- |
| `/var/jb/usr/libexec/idroid-anisetted` | `src/idroid_anisetted.mm` | Local HTTP daemon (`127.0.0.1:6969`, `arm64e`) providing GSA ADI Anisette, Store AMD, per-DSID Store V1 MD, KBSYNC, and SAP-200 Mescal signing backed by `apple-auth` + MbedTLS. |
| `/var/jb/Library/LaunchDaemons/dev.idroid.ext.anisetted.plist` | `pkg/var/jb/Library/LaunchDaemons/...` | Rootless LaunchDaemon (`RunAtLoad`, `KeepAlive`) launching `idroid-anisetted --port 6969 --state-dir /var/jb/var/db/idroid-auth`. |
| `/var/jb/usr/libexec/idroid-nacd` | `src/idroid_nacd.mm` | Standalone on-device Absinthe/NAC daemon (`127.0.0.1:19836`, pure `arm64` non-PAC for Unicorn ARM64 W^X JIT). Extracts & SHA-256-verifies macOS 27.0.1 (`26A434`) `AppleAccount` on demand from Apple's official restore archive via `WindySha/iOSStore` (`NSURLSession` Range client), runs `setup.icloud.com/setup/qualify/{cert,session}` with a deterministic synthetic Mac identity (`IOPower:/` omitted -> bitmask `0x03`), and serves `X-MMe-Nas-Qualify` signatures for iCloud login. |
| `/var/jb/Library/LaunchDaemons/dev.idroid.ext.nacd.plist` | `pkg/var/jb/Library/LaunchDaemons/...` | Rootless LaunchDaemon (`RunAtLoad`, `KeepAlive`) launching `idroid-nacd --port 19836 --state-dir /var/jb/var/db/idroid-auth`. |
| `/var/jb/usr/lib/TweakInject.dylib` | `src/tweak_inject.mm` | Minimal rootless loader (filters `/var/jb/usr/lib/TweakInject/*.plist`) + process-scoped `DYLD_INTERPOSE` for Keychain `akpu/SecAccessControl -> cku` remap and FairPlay IPC short-circuit. |
| `/var/jb/usr/lib/TweakInject/AuthCompat.dylib` | `src/auth_compat.mm` | Process-scoped ObjC hooks for AuthKit, AppleAccount, Keychain/CDP, MobileActivation, Storefront, AMS, Mescal, KBSYNC, purchase, and download compatibility. |
| `/var/jb/usr/lib/TweakInject/AuthCompat.plist` | `pkg/var/jb/usr/lib/TweakInject/...` | Bundle/executable allowlist controlling which processes load `AuthCompat.dylib`. |
| `/var/jb/usr/libexec/idroid-auth-selftest` | `src/selftest.m` | On-device smoke test checking `127.0.0.1:6969` endpoints and `AKAnisetteProvisioningController`. |

### Directory Layout

```text
idroid-apple-auth/
├── LICENSE                    # GPL-3.0-or-later
├── README.md                  # This document
├── DEBIAN/control             # Package metadata & single source of truth for Version
├── fetch_deps.sh              # Fetches & verifies pinned third-party sources into deps/
├── build_deps.sh              # Cross-compiles MbedTLS, apple-auth (arm64e), Unicorn ARM64 W^X & iOSStore NAC subset (arm64)
├── build.sh                   # Builds all binaries, lints plists, packs .deb
├── deploy.sh                  # Pushes and installs .deb onto a connected Android device via adb
├── patches/
│   └── apple-auth-per-dsid.patch # Per-DSID Store V1 (X-Apple-MD) provisioning support on apple-auth v0.1.3
├── selftest.entitlements      # AuthKit client entitlements for idroid-auth-selftest
├── pkg/var/jb/...             # Static LaunchDaemon & TweakInject filter plists
├── src/
│   ├── idroid_anisetted.mm    # Local Anisette / AMD / MD / KBSYNC / SAP-200 daemon (arm64e)
│   ├── idroid_nacd.mm         # Standalone on-device Absinthe/NAC daemon (arm64 + Unicorn ARM64 + AppleAccount 26A434)
│   ├── tweak_inject.mm        # Rootless loader + DYLD_INTERPOSE (Keychain & FairPlay guard)
│   ├── auth_compat.mm         # AuthKit / AA / CDP / MAD / AMS / Store ObjC compatibility tweak
│   └── selftest.m             # On-device smoke-test binary
├── tools/
│   ├── macos_nac_relay.m      # Optional macOS-side loopback Absinthe/NAC relay (fallback/reference)
│   └── nac_arm64_proto.cpp    # Host macOS ARM64 NAC prototype & symbol/shim inspection CLI
├── deps/                      # Git-ignored; populated by ./fetch_deps.sh (mbedtls-3.6.2/, apple-auth/, unicorn-2.1.1/, iOSStore/)
├── build/deps/                # Git-ignored; cached static libs (libmbed*, libapple_auth.a, libunicorn_arm64.a, libipa_nac_ios.a)
└── out/                       # Git-ignored; built .deb and staging output
```

---

## Local Daemon HTTP API (`127.0.0.1:6969`)

`AuthCompat.dylib` talks to `idroid-anisetted` over plain POSIX sockets so `NSURLSession` hooks never re-enter.

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Status, `apple_auth_version`, provisioning flags, persistent `device_id`, `hardware_hex` (40-hex), `store_guid` (12-hex), `routing_info`, and hit counters. |
| `GET /v1/anisette` (also `/`, `/anisette`, `/reprovision`) | Generates fresh GSA ADI `X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, timestamps, plus GSA-scoped `X-Idroid-GSA-Client-Info` and `X-Idroid-GSA-Device-Id`. Auto-provisions on first request. |
| `POST /v1/erase` | Clears persisted GSA ADI profile. |
| `GET /store` | Generates Store AMD (`X-Apple-AMD`, `X-Apple-AMD-M`, `X-Apple-AMD-RINFO`), auto-provisioning via `auth.itunes.apple.com/auth/v1/otp/1.5/finish` if needed. |
| `POST /store/start`, `POST /store/finish?session_id=...`, `POST /store/erase` | Client-driven Store AMD provisioning session (`spim` -> `cpim` -> `settingInfo` + `transportKey`) used by `AMSAnisetteProvisionTask`. |
| `GET /md?dsid=<dsid>`, `POST /md/start?dsid=...`, `POST /md/finish?dsid=...&session_id=...`, `DELETE /md?dsid=...` (or `/md/erase`) | Per-DSID Store V1 `X-Apple-MD` / `X-Apple-MD-M` provisioning and OTP generation. |
| `GET /v1/kbsync?dsid=<dsid>[&hw=<hex>]` | Generates FairPlay-compatible `kbsync` packet for `<dsid>` bound to the 12-hex `store_guid` (`hardware6`, or optional explicit `hw`). |
| `POST /v1/mescal-sign` (also `/sign`) | Signs raw request payload (or SHA-1 digest) with a live SAP-200 (`SapPlatform::macos`) session, returning raw binary signature bytes (`application/octet-stream`). |

---

## How Compatibility Works

### 1. Apple Account (GSA / AuthKit / AppleAccount / Keychain / CDP)
- **Software Anisette & Identity Alignment**: `idroid-anisetted` persists a schema-v2 identity (`device_id`, 20-byte `hw`, `local_user_hash`, 12-hex `store_guid`) under `/var/jb/var/db/idroid-auth/identity.json`. `AuthCompat.dylib` serves GSA Anisette across `AKNativeAnisetteService`, `AKAnisetteProvisioningService`, `AKAnisetteProvisioningController`, and `AIASSession`, aligning `X-MMe-Client-Info` and `X-Mme-Device-Id` on GSA/iCloud requests while leaving native iOS headers untouched on unrelated requests.
- **No-SEP BAA, Keychain, Reachability & Sign-In/Sign-Out Compatibility**:
  - Exempts processes from hardware BAA attestation (`AKDevice`, `AKStrongDeviceIdentitySigner`, `AKBAAAttestationData`).
  - Remaps passcode/SEP-gated Keychain attributes (`kSecAttrAccessControl` and `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` / `akpu`) to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (`cku`) via both C-level `DYLD_INTERPOSE` (`SecItemAdd`/`SecItemUpdate`) and ObjC `ACDKeychain` / `ACDKeychainManager` hooks.
  - Prevents non-SEP `cdpd` repair loops (`CDPDClientHandler`, `CDPDStateMachine`).
  - Network reachability (`AKNetworkObserver.isNetworkReachable` and `CPNetworkObserver.isNetworkReachable`) is now handled natively by iDroid's NECP `SystemConfig`/`DNSAgent` netagent (PR #4766) with no reachability hooks needed.
  - Unblocks Settings → Apple Account → Sign Out cleanly without `backupd`, SEP Find My Activation Lock, or FPFS ACL support in `bird`: reports restore complete (`AAUISignOutFlowControllerDelegate._completedRestoreFromiCloud:`), reports Find My off (`AAUIDeviceLocatorService`), uses the fast legacy sign-out path (`AAFeatureFlags.isBetterSignOutEnabled = NO`, `AAUIFeatureFlags.isSignOutRedesignEnabled = NO`, `AAUISignOutController._dataclassOptions = @{}`), overrides `FindMyDeviceAccountNotificationPlugin`'s `ACErrorDeniedByPlugin (17)` veto on `AppleAccount` deletion in `accountsd` (`ACDAccountNotifier.canRemoveAccount:inStore:error:`), and skips `BRAccountNotificationPlugin` in `accountsd` (PR #4767 resolved `bird`'s `currentPersona` mismatch, but `bird` still aborts in `fileproviderd`/`libfssync` on `cannotSetACL`).
  - Eliminates the 180-second APNs registration stall during Settings Sign-In (`IDSSignInController` `waitUntilRegistered = NO`, `signInTimeout <= 5s`) and guards against background `ShouldForce` renewal bursts in `accountsd` (`fmflocatord` is now disabled upstream by iDroid PR #4768).
  - Reports local activation state in `mobileactivationd` (`DeviceType`, `MobileActivationDaemon`).

### 2. FairPlay Short-Circuit & App Store Browsing
- **FairPlay Guard**: Because `fairplayd.H2` is disabled on iDroid, `TweakInject.dylib` short-circuits `bootstrap_look_up*` and `xpc_connection_create_mach_service` for `com.apple.fairplayd*` / `com.apple.fpsd*`, and `AuthCompat.dylib` guards `AMSFairPlayContext`, `AMSKeybag` context queries, and `SSVFairPlay*` so store processes never block on missing FairPlay daemons.
- **Storefront & Media Token**:
  - Disables AppSSO and HTTP/3 on `amp-api` / `mzstatic.com`. (`NSPPrivateAccessTokenFetcher` fails fast natively once `com.apple.networkserviceproxy` is disabled upstream.)
  - Captures storefront `apiToken` responses as a fallback for `AMSMediaTokenService.fetchMediaToken`.
  - Repairs `Placeholder.mill` `iconArtwork` URLs in `amp-api` responses.
  - Initializes the iTunes Store account type in `accountsd` (`_addiTunesStoreAccountType`) and disables AMS reverse push (`AMSDefaults.reversePushEnabled = 2`).

### 3. Store Sign-In, Session Binding & Plaintext `.ipa` Purchase/Install
- **`dt:1` Session & SAP-200 Alignment**:
  - `idroid-anisetted` signs store requests with `SapPlatform::macos` (SAP-200 / `dt:1`).
  - `AuthCompat.dylib` rewrites `POST /auth/v1/native` to `/auth/v1/native/fast` with `MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)` and sets `_sharedComponentFairPlayDeviceType` / `_fairPlayDeviceTypeString` to `dt:1`. This aligns the issued `mz_at0` cookies and `X-Token` with `dt:1`, eliminating `3027 MZCommerce.NoAuthorization` errors on `subsEntitlements` and `amp-account`.
- **Purchase & Plaintext Universal `.ipa` Delivery**:
  - Aligns `AMSDevice.deviceGUID`, `AMSDevice.uniqueDeviceId`, and `SSDevice.uniqueDeviceIdentifier` to the persistent 12-hex `store_guid` (`hardware6`), matching `kbsync(dsid, hardware6)`.
  - Rewrites `buyProduct` `User-Agent` to `MacAppStore/3.0 ... AMS/1 (dt:1)` and strips `X-Apple-TA-*` app-thinning headers (`AMSPurchaseRequestEncoder` + `rewrite_store_request`). Because Apple's store server does not send FairPlay transport-encrypted `dpInfo` (`hi32`) chunks to `MacAppStore (dt:1)` requests with a 12-hex GUID, `MZBuy.woa/wa/buyProduct` returns **`HTTP 200 st=0 items=1 dp=0 sinfs=1`** with a plaintext universal `.ipa` on `iosapps.itunes.apple.com` that `appstored`'s stock streaming unzip + `installd` pipeline installs cleanly with `SC_Info/*.sinf`.
  - Auto-resolves the `"Require password for additional purchases on this device?"` policy dialog (`Require After 15 Minutes`) in `PerformPurchaseTask` so `buyProduct` proceeds smoothly after password entry.
  - Retains a multi-stage fallback in `AppInstallDownloadTask` (`ClonedBuy` / `FinanceBuy` / `volumeStoreDownloadProduct` / `DownloadDispatch`) in case a response ever includes `dp_info`.

---

## Building & Deploying

### Prerequisites
- macOS with Xcode iOS SDK (`xcrun --sdk iphoneos --show-sdk-path`), `cmake`, `git`, `curl`, and `python3`.
- Third-party dependencies (`mbedtls-3.6.2`, `apple-auth` `v0.1.3` + `patches/apple-auth-per-dsid.patch`, `unicorn` `2.1.1`, and `WindySha/iOSStore`) are fetched and SHA-256-verified automatically by `./fetch_deps.sh` (invoked automatically by `./build.sh` / `./build_deps.sh`).

### Build `.deb`

```sh
# Fetch pinned deps (first run), cross-compile static libs (cached under build/deps/lib/), and build .deb:
./build.sh
```

Output: `out/dev.idroid.ext.appleauth_<Version>_iphoneos-arm64.deb` (version is read directly from `DEBIAN/control`).

### Deploy to Android Device (iDroid App)

```sh
# Build + push + stop iDroid + install via guest dpkg + relaunch app:
ANDROID_SERIAL=<device-serial> ./deploy.sh --build

# Or deploy an already-built .deb without rebuilding:
ANDROID_SERIAL=<device-serial> ./deploy.sh
```

Alternatively, install the `.deb` directly through Sileo / `dpkg -i` inside booted iOS and reboot iDroid.

---

## Runtime State, Configuration & Diagnostics

| Path (inside iOS guest) | Purpose |
| --- | --- |
| `/var/jb/var/db/idroid-auth/identity.json` | Persistent device identity (`device_id`, `hardware_hex`, `local_user_hash`, `store_guid`, `routing_info`). |
| `/var/jb/var/db/idroid-auth/gsa_profile.bin` | Provisioned GSA ADI profile. |
| `/var/jb/var/db/idroid-auth/store_profile.bin` | Provisioned Store AMD profile. |
| `/var/jb/var/db/idroid-auth/md_<dsid>.bin` | Provisioned per-DSID Store V1 MD profile(s). |
| `/var/jb/var/db/idroid-auth/storefront.txt` | Optional storefront override when signed out (default: `143465-19,29`). |
| `/var/jb/var/db/idroid-auth/auth_native_mode.txt` | Optional `/auth/v1/native` rewrite mode override: `mac-fast` (default), `fast`, `itunes-ua`, or `off`. |
| `/var/jb/var/db/idroid-auth/AppleAccount_26A434` | On-demand extracted & SHA-256-verified macOS 27.0.1 (`26A434`) `AppleAccount` Mach-O (`4,771,992 B`, never bundled in `.deb`). |
| `/var/jb/tmp/anisetted.log` (rotates to `.log.1` at 512 KB) | `idroid-anisetted` operational log (zero PII). |
| `/var/jb/tmp/nacd.log` (rotates to `.log.1` at 512 KB) | `idroid-nacd` operational log (zero PII). |
| `/var/jb/tmp/auth-compat.log` (rotates to `.log.1` at 512 KB) | `AuthCompat.dylib` trace log across hooked processes (zero PII: never logs emails, passwords, raw cookies, or tokens). |
| `/var/jb/tmp/.run-auth-selftest` | Touching this file before boot triggers `idroid-auth-selftest` 12s after `idroid-anisetted` starts (writes `/var/jb/tmp/auth-selftest.log`). |

---

### Optional: iCloud Sign-In Verification via macOS Loopback NAC Relay

`setup.icloud.com/setup/signin/v2/login` requires an Absinthe/NAC `X-MMe-Nas-Qualify` header (without it, Apple returns `HTTP 400` with `x-apple-reason-code: 3005`). Since open-source `apple-auth` does not implement Absinthe/NAC, `AuthCompat.dylib` optionally queries `POST http://127.0.0.1:19836/absinthe-sign` (failing fast with a 5s backoff when absent).

To sign into iCloud in **Settings** using a Mac's native `AppleAccount.framework` (`AAAbsintheSigner`):

```sh
# 1. Build and run the loopback-only macOS NAC relay on your Mac
clang -O2 -fobjc-arc -framework Foundation \
  tools/macos_nac_relay.m \
  -o build/macos_nac_relay
./build/macos_nac_relay --port 19836

# 2. Forward loopback port 19836 to the phone over USB
adb -s <device-serial> reverse tcp:19836 tcp:19836
```

Once signed in, you can stop the relay and remove the reverse forward (`adb -s <device-serial> reverse --remove tcp:19836`).

---

## Verified Status & Known Boundaries

Verified end-to-end on Xiaomi 17 (`iOS 27.2.1` / `24B156`, `iDroid main` `edd386c3`, `v0.4.3`):

| Capability | Status | Notes |
| --- | --- | --- |
| Apple Account GSA sign-in + 2FA | **Working (standalone)** | Live GSA Anisette + 2FA works standalone via `idroid-anisetted`. |
| On-device Absinthe / NAC (`idroid-nacd`) | **Working (standalone)** | Verified on Xiaomi 17 with zero Mac / zero `adb reverse`: extracts macOS 27.0.1 (`26A434`) `AppleAccount` directly from Apple's CDN via 60 Range requests (55.13 MB in 30.5s), verifies SHA-256 (`3ce4f8abcfadbd17`, `4,771,992 B`), establishes live `qualify/cert` (2385 B) → `qualify/session` (698 B) in 262–670 ms via Unicorn ARM64 W^X JIT, and signs login payloads (`690 B -> 1093 B` / `539 B -> 933 B`, bitmask `0x03`, 100% synthetic identity). |
| iCloud sign-in & sign-out in Settings | **Working (standalone)** | Full fresh standalone sign-in (`POST /setup/signin/v2/login` → `HTTP 200`, `28,477 bytes`, `status=0` + `/setup/get_account_settings` `HTTP 200` + App Store `/auth/v1/native/fast` `HTTP 200`) and clean Settings → Apple Account → Sign Out verified live on Xiaomi 17 with zero Mac / zero `adb reverse`. |
| App Store storefront browsing & search | **Working (standalone)** | `apiToken`, `AMSMediaToken`, `subsEntitlements` (`HTTP 200 st=0`), `amp-account` (`HTTP 200`), icons, and ratings load cleanly. |
| App purchase & download / install | **Working (standalone, Mac-compatible iOS apps)** | Verified with `com.tencent.QQMusic` (`414603431`): `MZBuy` returns `HTTP 200 st=0 items=1 dp=0 sinfs=1` (428 MB universal `.ipa`), downloads in ~5s, and installs `517M QQMusic.app` + `SC_Info/QQMusic.sinf` cleanly via stock `installd`. |
| Launching App Store apps with FairPlay DRM (`cryptid=1`) | **Not supported (by design)** | App Store binaries ship with `LC_ENCRYPTION_INFO_64` (`cryptid=1`). `ikernel` has no FairPlay decryption pager, and DRM decryption / FairPlay bypasses are strictly out of scope. Unencrypted IPAs (`cryptid=0`) launch normally. |
| Downloading iOS-only apps opted out of Apple Silicon Mac | **Known limitation** | Under `MacAppStore (dt:1)`, apps whose publisher disabled Apple Silicon Mac availability (e.g. QQMail, WeChat, Xiaohongshu) return *"App Not Compatible"* from `MZBuy`. Future work would require establishing a separate `StoreProtocol::configurator` session for `DownloadDispatch` (`ent/download`) rather than `MacAppStore` `MZBuy`. |
