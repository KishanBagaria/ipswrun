# ipswrun

ipswrun runs an arm64 Mach-O binary against the system libraries of macOS (11+), iOS/tvOS (14+), visionOS, or watchOS (26+), fetching only the parts it needs from Apple's restore image (IPSW) or OTA. You don't need a device running that release, a VM, or the multi-gigabyte image downloaded on disk.

Use it to see what a framework does or what a private API returns on every release across history.

## Try it

Download a prebuilt binary from [GitHub Releases](https://github.com/KishanBagaria/ipswrun/releases) (`darwin-arm64`, `linux-amd64`, or `linux-arm64`), or build from source on an Apple silicon Mac with Go 1.27+:

```sh
go build -o ipswrun ./cmd/ipswrun
codesign --force --sign - --entitlements hypervisor.entitlements ipswrun
make -C examples bin/guest

./ipswrun 11.0.1,27.3.1 examples/bin/guest
```

Signing with [`hypervisor.entitlements`](hypervisor.entitlements) enables native execution via Apple's Hypervisor.framework (without downloading `libunicorn`); an unsigned binary falls back to Unicorn automatically.

The same executable, [`examples/guest.c`](examples/guest.c), reports the system it found itself in, six years apart:

```
==> macOS 11.0.1 (20B29)
macOS 11.0.1 (20B29)
loaded /System/Library/PrivateFrameworks/SoftLinking.framework/SoftLinking
sqlite 3.32.3: 1 row(s) in /Users/emu/guest.sqlite
==> macOS 27.3.1 (26C91)
macOS 27.3.1 (26C91)
loaded /System/Library/PrivateFrameworks/SoftLinking.framework/SoftLinking
sqlite 3.54.0: 1 row(s) in /Users/emu/guest.sqlite
```

The `--device` decides the system: a Mac (default `Macmini9,1`) runs macOS, an iPhone or iPad runs iOS, an Apple TV runs tvOS, a Vision Pro (`RealityDevice14,1`) runs visionOS, and an Apple Watch (`Watch7,1`+) runs watchOS. The same source built for iOS (this needs Xcode, not only its command line tools):

```sh
make -C examples PLATFORM=ios bin/ios/guest

./ipswrun --device iPhone11,2 14.0,18.7.12 examples/bin/ios/guest
```

```
==> iOS 14.0 (18A373)
iOS 14.0 (18A373)
loaded /System/Library/PrivateFrameworks/SoftLinking.framework/SoftLinking
sqlite 3.32.3: 1 row(s) in /var/mobile/guest.sqlite
==> iOS 18.7.12 (22H390)
iOS 18.7.12 (22H390)
loaded /System/Library/PrivateFrameworks/SoftLinking.framework/SoftLinking
sqlite 3.43.2: 1 row(s) in /var/mobile/guest.sqlite
```

A release typically fetches 150–600 MB and takes from twenty seconds to a few minutes, nearly all of it download. Running the same release again reuses what was fetched.

## Every release

`all` runs the guest against the first and last release of every major version:

```sh
./ipswrun all ./zlib-version
```

```
==> macOS 11.0.1 (20B29)
zlib 1.2.11
==> macOS 11.6 (20G165): same as macOS 11.0.1 (20B29)
==> macOS 12.0.1 (21A559): same as macOS 11.0.1 (20B29)
==> macOS 12.6 (21G115): same as macOS 11.0.1 (20B29)
==> macOS 15.0 (24A335)
zlib 1.2.12
==> macOS 15.6.1 (24G90): same as macOS 15.0 (24A335)
...
```

A release whose output and exit status repeat an earlier one says `same as`, so the output shows where behaviour changed. A release that fails does not stop the ones after it.

The first argument chooses the releases, of macOS or iOS as the `--device` runs:

| Release | Runs against |
| --- | --- |
| `15.2` or `24C101` | that release, by version or build |
| `26C5047e` | a macOS beta build from the bundled AppleDB snapshot, resolved locally for the selected device. For newer betas, pass the Apple IPSW URL |
| `latest` | the newest release |
| `all` | the first and last release of every major version, and the newest |
| `15` | those of `all` under it: 15.0 and 15.6.1 |
| `15.*` | every release of version 15 |
| `15.0..15.6.1` or `24A335..24G90` | every release between the two inclusive, oldest first (also works with `latest` or beta builds) |
| `https://…/UniversalMac_15.3_24D60_Restore.ipsw` | the restore image at that URL |
| `/path/to/UniversalMac_Restore.ipsw` | a local restore image on disk |
| `11,15.2,27.3.1` | several of the above |

Releases are built in for macOS ([`macos.tsv`](releases/macos.tsv)), iOS ([`ios.tsv`](releases/ios.tsv)), tvOS ([`tvos.tsv`](releases/tvos.tsv)), visionOS ([`visionos.tsv`](releases/visionos.tsv)) and watchOS ([`watchos.tsv`](releases/watchos.tsv)), resolving with nothing looked up. Newer or older releases come from Apple's feed ([macOS](https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml), [iOS/tvOS](https://itunes.apple.com/WebObjects/MZStore.woa/wa/com.apple.jingle.appserver.client.MZITunesClientCheck/version)) or [ipsw.me](https://ipsw.me) (followed only to https URLs on Apple's hosts, and verified against the build). A version no release has, such as `11.0`, stands for the releases under it (11.0.1). macOS 13 and 14, iOS/tvOS 16 and 17, and OTAs are skipped unless you pass [`--stream-compressed`](#what-does-not-work).

## Usage

```sh
ipswrun [flags] <release> <guest executable or source> [guest arguments...]
ipswrun [flags] --save-snapshot <dir> <release> [<warmup executable or source> [arguments...]]
```

On macOS with Xcode, pass a single C, Objective-C, or Swift file directly:

```sh
./ipswrun all examples/foundation.m
```

ipswrun compiles the file once into a temporary arm64 executable for the system the `--device` runs, macOS 11 or iOS 14 and later, with the flags of [`tests/guests.mk`](tests/guests.mk): Objective-C guests get ARC and Foundation. The executable of an `--agent` or `--daemon` may be a source file too. For extra libraries, custom compiler flags, or entitlements, pass a prebuilt executable.

The program you run, the guest, is an ordinary executable built on a Mac:

```sh
clang -arch arm64 -mmacosx-version-min=11.0 -Wl,-no_fixup_chains -o guest guest.c
xcrun --sdk iphoneos clang -arch arm64 -mios-version-min=14.0 -Wl,-no_fixup_chains -o guest guest.c
```

`-no_fixup_chains` is what lets every release's dyld load it. A binary with only arm64e code, as Apple's own are, is loaded too. [`tests/guests.mk`](tests/guests.mk) has the flags for Objective-C and Swift too; `make -C examples PLATFORM=ios` builds the examples for iOS into `examples/bin/ios`. [`examples/run.sh`](examples/run.sh) builds ipswrun and one of the examples and runs it on macOS with the flags it needs: `examples/run.sh prefs`.

An executable can also be the release's own, by `system:` and its path there: `system:/usr/libexec/dirhelper`.

What the guest gets:

- **That release's code.** It is loaded by the release's own dyld against the release's own dyld shared cache, so `dlopen` of any system framework, private ones included, gets the code that shipped.
- **A home directory**: `/Users/emu` on macOS, as the user `emu`, and `/var/mobile` on iOS, as the user `mobile`. By default it is a temporary directory that is deleted after the run. Pass `--home <dir>` to keep what the guest writes there, which is the usual way to get results out. With several releases, give each its own: `--home 'out/{build}'`.
- **The device it asked for.** `hw.machine` and `hw.model` name the `--device`, and on iOS its board.
- **Standard output and error.** Run against one release, what the guest writes is passed on as it writes it. With several releases, and for a guest started beside the first, it is kept until the run ends, which is what lets a release that repeats an earlier one say `same as`; a guest that writes more than 64 MB then stops the run.
- **Its exit status**, which becomes ipswrun's: 128 and the signal's number for a guest that a signal ended, as a shell reports it, a fault of its own among them (139 for memory that is not there), with what the fault was and where on standard error. ipswrun itself exits 2 for a bad command line, 70 for a run that failed, and 75 when a `--stop-on-*` trigger ended the run before the main guest exited. With several releases it exits 70 if any run failed, otherwise 1 if any guest exited nonzero.

## Several guests

Other guests can be started beside the first to provide Mach services to it, each a process of its own: `--agent` as the same user, `--daemon` as root. [`examples/client.c`](examples/client.c) uses an XPC service and a plain Mach port of [`examples/server.c`](examples/server.c):

```sh
./ipswrun --agent com.example.ipswrun.echo,com.example.ipswrun.reverse=examples/bin/server 27.3.1 examples/bin/client
```

```
echo 1: "HELLO, SERVER", the server's request 1; it is another process: 1, and it knows this one: 1
echo 2: "AND AGAIN", the server's request 2; it is another process: 1, and it knows this one: 1
reverse: answer 101 with 70000 bytes, reversed: 1, in memory of its own: 1; the server knows this process: 1
```

The other guest can be one of the release's own daemons, which decides whom it serves by what the client's code signature says: [`examples/prefs.c`](examples/prefs.c) and [`examples/adi.c`](examples/adi.c) each run beside one.

The run is the first guest's: its output and its exit status. When it exits, the others are sent SIGTERM if they watch for it and have five seconds to finish. What they wrote is shown on standard error under their names, and `--trace` shows every guest's calls and what the messages between them say.

## Options

| Flag | What it does |
| --- | --- |
| `--cwd <dir>` | initial directory for the main guest (default `/`). Use `--cwd '~/tmp'` for a writable directory under the guest home |
| `--home <dir>` | host directory the guest sees as its home, `/Users/emu` or `/var/mobile` (default: a temporary one, deleted afterwards). `{build}` and `{version}` are filled in per release, and one is required with several |
| `--data <dir\|none>` | host directory to be the machine's data volume, where a device keeps what changes (on a Mac `/Library`, `/private/var`, `/Users` and the rest the release names; elsewhere `/private/var`): what the release has for a new device, and then what the guests make of it, kept for the next run. `{build}` and `{version}` in it become the release's. Pass `none` for no data volume (default: a temporary one, new for each run; [`limits.md`](limits.md#the-data-volume)) |
| `--data-base <dir>` | read-only base data volume directory layered beneath `--data` (or an ephemeral upper overlay deleted afterwards) using copy-on-write (`clonefileat` on APFS, `FICLONE` on Linux, sparse copy fallback) so mutations never alter the base. `{build}` and `{version}` as in `--home` |
| `--hook <program>=<library>` | a dynamic library of the host's, built for the guest's platform (arm64e for the system's own programs), that dyld loads into every program of that name before the program's own code runs (repeatable; a pattern names several). It is dyld's own `DYLD_INSERT_LIBRARIES`, as a Mac whose AMFI allows it honours it, and the library is at `/emu/hooks/<its name>` in the guest. What it changes is the run's doing: the program is then not running as shipped. |
| `--snapshot <dir>` | boot directly into a warm machine snapshot saved by `--save-snapshot` (restoring `mmap`-backed guest RAM, kext host state, and settled daemons with a fresh CoW data/home overlay) instead of cold-booting. `{build}` and `{version}` as in `--home` |
| `--save-snapshot <dir>` | warm requested daemons/services (`--warm-service`, `--daemon`, `--agent`, `--on-demand`), kexts (`--warm-kext`), and an optional warmup guest, settle, and save a reusable snapshot directory to disk then exit. `{build}` and `{version}` as in `--home` |
| `--warm-kext <name>` | kernel extension to preload inside `--save-snapshot`: `iosurface` or `fairplay` (`macOS 11+` / `iOS 16+` `MH_FILESET` kernelcaches; repeatable) |
| `--warm-service <name>` | Mach service whose launchd daemon or agent is pre-launched and settled inside `--save-snapshot` (repeatable) |
| `--mount <guest dir>=<host dir>` | another host directory the guest sees and may change, at that guest path, such as `--mount /var/db=out/db` (repeatable). When resuming a snapshot, a new mount path sends `VQ_MOUNT` to existing filesystem watches and triggers selected `StartOnMount` jobs. `{build}` and `{version}` in the host directory as in `--home` |
| `--service <name>` | a Mach service the guest provides, as a daemon started by launchd does: it can check that name in, and look it up as a client (repeatable). Without it no name can be checked in, as for any program run by hand |
| `--agent <service>[,<service>…]=<executable> [arguments]` | another guest, started beside the first as the same user, that provides these Mach services (repeatable). Arguments are separated by spaces |
| `--daemon <service>[,<service>…]=<executable> [arguments]` | the same, as root |
| `--on-demand <service>` | have the release's own daemon or agent for a Mach service started when the first message arrives, as its launchd plist says to, or at startup for `RunAtLoad` or `KeepAlive=true` (repeatable). A label also selects jobs without a Mach service. `StartInterval` counts from load and again from each exit. Restarts respect the job’s throttle interval. `SuccessfulExit` implies an initial launch unless the plist specifies `AfterInitialDemand`, even as false. By default, messages can start `dirhelper`, `containermanagerd`, `notifyd`, `distnoted`, `cfprefsd`, `fseventsd`, `systemstatusd` and the font service (`fontd` on macOS, `fontservicesd` on iOS) from the release. On macOS, messages can also start `coreservicesd`, `diskarbitrationd` and `configd`. With a data volume, including the default temporary one, messages also start `logd` and its helper. A pattern names several (`com.apple.trustd*`), and `*` every one, with which a shell gets its user from opendirectoryd, a minute or so later ([`limits.md`](limits.md#daemons-on-demand)). What such a daemon writes to its own output, and that it ended, is shown with `--trace` only |
| `--env KEY=VALUE` | sets or replaces a variable for every guest (repeatable). `--env KEY` removes it. On macOS, `PATH` defaults to `/usr/bin:/bin:/usr/sbin:/sbin` and `SHELL` to `/bin/zsh` |
| `--system <path\|minimal>` | system-volume file, directory ending in `/`, or `minimal` (feature flags, `SystemVersion.plist`, `/usr/share/icu/`, `/usr/lib/libobjc-trampolines.dylib`, sandbox profiles, and `/bin/`, `/sbin/`, `/usr/bin/`, `/usr/sbin/`, `/usr/libexec/`) the guest may read (repeatable; default: all of it; giving any closes the rest) |
| `--identity` | give the machine a device identity of its own (serial numbers, ECID, and kernel-derived UUIDs), made up the first time in the form a real device takes and kept in `--data` for subsequent runs |
| `--restore-disk` | present the IPSW system image read-only to the storage drivers of a `VirtualMac2,1`. Reads use the image cache. The root device is matched by APFS volume UUID. With `--identity`, empty Preboot and Data volumes of the device's own UUIDs are added to its container in memory, and `statfs` names their devices; without it Data and Preboot have no disk devices. Incompatible with `--disk` and snapshots |
| `--disk <image>` | give a `VirtualMac2,1` a disk: a raw disk image, whose partitions and APFS containers and volumes Apple's own drivers publish in the I/O Registry. The guests' files are not on it (see `--data`), and what the drivers write is written to the image |
| `--root` | run the guest as root, as `sudo` does |
| `--network` | let the guests make TCP, UDP and ICMP connections and DNS lookups beyond the emulated machine, by sockets of this computer's ([`limits.md`](limits.md#tcp-beyond-the-machine)). Without it the machine has no network but itself (127.0.0.1 and ::1), and is told there is no way to any other address, as a Mac with no network is |
| `--cache <dir>` | where downloaded image ranges and the pinned `libunicorn` (when using Unicorn) are kept between runs (default `ipswrun/cache` in the user cache directory). With an existing read-only range cache, online runs keep newly fetched ranges in memory for that run. |
| `--prune-cache` | remove cached restore image downloads from `--cache`, skipping images locked by other runs on this host, then exit |
| `--stream-compressed` | allow downloading one compressed disk image member front to back, for macOS 13 and 14 and iOS 16 and 17 |
| `--report <file>` | write a JSON summary: version, build, shared cache UUID, exit code, pages mapped, requests, bytes and seconds. `{build}` and `{version}` as in `--home` |
| `--json` | emit structured JSON on stdout (for single/multi runs, `--bisect`, `--releases`, `--plan`, and errors), including typed stop diagnostics, refused launchd services, child crashes with what their libraries told the crash reporter (`crash_info`), and ring-buffered traces |
| `--plan` | resolve releases, backend, cache status, and snapshot readiness without downloading or running, then exit |
| `--offline` | resolve releases from built-in tables, require cached `libunicorn` (when using Unicorn) and cached image ranges/keys, and disallow network requests and `--network`. A complete range cache can be mounted read-only. Keep the empty `lock` files and avoid pruning or updating the cache from the host while a VM reads it. |
| `--timeout <seconds>` | how long the guest may run on each release, counted from when it starts (default 900). Time the host spends fetching is not counted, here or on any clock the guests see |
| `--fast-clock` | warp the virtual clock directly to the next timer deadline whenever all guest threads are idle/sleeping |
| `--stop-on-exit <pattern>` | stop the run cleanly when any process whose label or basename matches `<pattern>` exits (`path.Match`; repeatable) |
| `--stop-on-frame <n>` | stop the run cleanly once the paravirtualized display has rendered at least `n` frames |
| `--stop-on-log <regex>` | stop the run cleanly when any guest stdout/stderr matches `<regex>` |
| `--bisect` | binary-search the selected releases for where the guest's output or exit status changed (exits 0 when found, 1 when both endpoints match, 70 on failure) |
| `--jobs <n>` | releases to run concurrently when running several (default 1); output is still printed in release order |
| `--trace` | print every emulated system call |
| `--trace-proc <pattern>` | trace only processes whose label or basename matches `<pattern>` (`path.Match`; repeatable; implies tracing) |
| `--trace-kind <kind[,kind...]>` | trace only calls in the listed categories (`launchd`, `xpc`, `mach`, `iokit`, `kext`, `files`, `net`, `proc`, `sandbox`, `errors`, `io`; repeatable; implies tracing) |
| `--trace-ring <n>` | keep only the last `n` trace lines in memory and emit them at exit/stop instead of streaming (implies tracing) |
| `--missing` | answer a system call or Mach trap that is not implemented with an error instead of stopping, and list them all, with how often each was made and from where, when the guest ends |
| `--missing-services` | list every Mach service lookup that launchd refused with `1102`, with caller, domain, count, and whether the release has a daemon or agent plist for it |
| `--device <product>` | the device whose releases run (default `Macmini9,1`): Mac (macOS), iPhone/iPad (iOS), Apple TV (tvOS), Vision Pro (visionOS), or `Watch7,1`+ (watchOS 26+) |
| `--backend <name>` | CPU execution backend: `auto` (default), `hypervisor` (Apple silicon macOS), `kvm` (arm64 Linux), or `unicorn`. `auto` uses the native hypervisor when available and falls back to Unicorn; `IPSWRUN_ENGINE` overrides `auto` |
| `--cpus <n>` | virtual CPUs for the emulated machine (default 1); values > 1 run guest threads and processes in parallel across hardware vCPUs on Hypervisor.framework or KVM (not supported on Unicorn) |
| `--releases` | print the releases `all` stands for (version, build, URL), then exit |
| `--version` | print the version, then exit |

A run that hangs can be looked into while it goes on: Ctrl-T (SIGINFO, on a Mac) or `kill -USR1 <ipswrun's pid>` writes to standard error, for every guest process and thread, what it waits for and in which call, and a backtrace named by image and symbol; the run goes on after it.

A guest or daemon that crashes is shown with what its libraries had left for the crash reporter, such as Swift's fatal error, libdispatch's `BUG IN CLIENT` or the reason of an uncaught exception. For a program another guest started, only `--trace` shows it.

## Requirements

- **Host:** macOS on Apple silicon, or Linux on arm64 or x86-64 with glibc.
- **To build:** Go and a C compiler, since dependencies use cgo.
- **On Linux:** bring a guest built on a Mac. It is given a commpage recorded on an Apple silicon Mac.
- **Network:** when using the Unicorn backend, the first run downloads a pinned, hash-verified `libunicorn` into the user cache directory (skipped when running natively on Hypervisor.framework or `/dev/kvm`). macOS 15 and later and iOS 18 and later images are encrypted, and their key comes from Apple's key service.

## What does not work

[`limits.md`](limits.md) ranks blockers and lists silent behavioral differences; [`limits-inventory.md`](limits-inventory.md) is the generated inventory of every unimplemented syscall, Mach trap, stop site, and unmeasured caveat.

- **GUI and hardware peripherals.** [WindowServer](limits.md#desktop-and-apps) requires `VirtualMac2,1` and `--missing`. iOS lacks the drivers for SpringBoard. Metal, most sensors and Secure Enclave keychains are unavailable. [I/O Registry coverage](limits.md#the-io-registry) varies by device.
- **Unstarted daemons and partial sandbox enforcement.** Most release daemons still require [`--on-demand`](limits.md#daemons-on-demand). For example, `SecKeyCreateRandomKey` needs `kSecUseDataProtectionKeychain` because the default macOS keychain uses `securityd`. Sandbox enforcement covers only a subset of Mach service registrations.
- **Air-gapped by default.** Only loopback (`127.0.0.1` and `::1`) exists unless `--network` is passed, which routes outbound TCP, UDP, ICMP, and DNS through the host; listening stays within the machine ([`limits.md`](limits.md#tcp-beyond-the-machine)).
- **Release and range-read gaps.** macOS 13–14 and iOS/tvOS 16–17 store the shared cache in deflate-compressed ZIP members and need `--stream-compressed` (3.6–4.5 GB for macOS, 1.1–1.4 GB for iOS). macOS < 11 (no arm64), iOS 12–13, `bridgeOS`, and pre-26 `arm64_32` watches are unsupported.
- **Unimplemented calls stop instead of guessing.** Any missing syscall, Mach trap, MIG routine, or driver stops the run with a message and guest backtrace; pass `--missing` to carry on and survey every gap in one run. POSIX thread cancellation (`pthread_cancel`) is absent, and Unicorn stays single-core (`--cpus <n>` requires Hypervisor.framework or KVM).

## What is tested

- **Cross-release guest matrix ([`tests/matrix.sh`](tests/matrix.sh)):** Runs the guests in [`examples`](examples) and [`tests/kernel`](tests/kernel) (listed in [`tests/guests.txt`](tests/guests.txt)) across macOS 11.0.1–27.3.1 and iOS 14.0–27.2.1 (`--device=iPhone11,2` and `iPhone15,2`) and diffs against [`examples/expected`](examples/expected) — covering frameworks, SQLite, Foundation, ObjC/Swift runtimes, CommonCrypto/`SecKey`, threads/libdispatch/Swift concurrency, files/locks/xattrs/ACLs/fsevents, Mach/XPC/CFRunLoop, launchd daemons, IOKit/kexts, pipes/PTYs/sockets/kqueue, processes, and signals. `adi` is macOS-only (on iOS the only `adid` is FairPlay's).
- **Command parity suite ([`tests/commands/run.sh`](tests/commands/run.sh)):** Runs the shell/CLI command lists on macOS 27.3.1 and diffs each against recorded Mac output, tracking known differences in [`tests/commands/known.tsv`](tests/commands/known.tsv).
- **Survey probes ([`tests/survey/run.sh`](tests/survey/run.sh)):** Reproducible `--missing` surveys across Apple frameworks, `/System/Library/LaunchDaemons`, and system binaries.
- **Host and guest comparisons.** [Check launchd registrations](tests/survey/checkin.py) against a Mac’s login session, [edit a mapped file](tests/kernel/memory/maphost.py) from the host, or [attach a volume to a restored guest](tests/survey/mountwatch.sh) and verify the waiting agent’s event.
- **Desktop login ([`tests/gui/desktop.sh`](tests/gui/desktop.sh)):** From nothing, makes a data volume for macOS 27.3.1 on `VirtualMac2,1`, a user with Apple's `sysadminctl`, logs them in by themselves, and fails unless the desktop is drawn (wallpaper, menu bar, Dock); the screenshot is left in its output folder: `tests/gui/desktop.sh <ipswrun> <cache> <out>`.
- **Go unit & integration tests ([`tests/test-hypervisor.sh`](tests/test-hypervisor.sh)):** Exercises `rangefs`, `dyldcache`, `emulator` (syscalls, Mach/MIG, multi-core, AMX, networking/ICMP, real kext execution), and `cmd/limitsgen` (inventory freshness and doc link/count checks).
- **tvOS, visionOS and watchOS:** One release each is run with `guest` and `foundation` (`AppleTV5,3` 18.6, `RealityDevice14,1` 27.2.1, `Watch7,1` `--stream-compressed` 26.0, a 4.4 GB download / 18 GB unpacked). Nothing else holds them to a device's output: the kernel answers what it answers on iOS.

## From another Go program

```sh
go get github.com/KishanBagaria/ipswrun@main
```

`releases.Select` finds a restore image, `rangefs.Open` opens it and `emulator.RunBuild` runs a guest on it: [`emulator/example_test.go`](emulator/example_test.go) is a whole program.

- `RunBuild` ends when its context is done, takes the guest's standard input from any `io.Reader` (`Run.Stdin`, nothing to read if nil), and gives back a `Machine` to be asked for the output, the exit status and the processes, and then closed.
- With no `Run.Home` or `Run.Data` the device is new, and what it kept is removed as the machine is closed.
- Runs may go on at the same time in one process. On Hypervisor.framework and KVM they share the process's one VM and its memory, and a run waits when others have all the virtual CPUs the host allows.
- The program needs cgo, and on macOS to be signed with [`hypervisor.entitlements`](hypervisor.entitlements) for native execution. Without that it needs `Run.Unicorn`, which `emulator.EnsureUnicorn` downloads.
- A program that runs the same guest again and again starts it sooner with the image's `KeepDecoded`, called before the run: large system files are then kept on disk as they are once decompressed. `Prefetch` downloads the parts that `Reads` said an earlier run read (one without `KeepDecoded`), several at once, where otherwise a guest waits for each. `FreeMemory`, once the guest has started, lets go of what only starting took; `debug.FreeOSMemory` then returns it to the system.
- Hypervisor.framework runs no guest while the process takes a CPU profile (`pprof.StartCPUProfile`). A run that is started then fails; one that is going on stands still until the profile ends.

## How it works

Four packages, one per layer:

- [`releases`](releases) turns a version, a build or `latest` into the URL of a device's restore image.
- [`rangefs`](rangefs) opens the restore image over HTTP ranges or from disk: ZIP directory → disk image (AEA-encrypted or UDIF) → GPT → APFS → file. A read fetches exactly the bytes it needs, and any response that is not exactly the requested range is refused.
- [`dyldcache`](dyldcache) parses the shared cache and produces pages rebased the way the kernel's shared-region pager would (slide info v2, v3, v5). It also reads which platform the cache was built for.
- [`emulator`](emulator) is a user-mode Darwin kernel that runs guest arm64 code natively via Apple's Hypervisor.framework (Apple silicon macOS) or Linux `/dev/kvm` (arm64 Linux), or on [Unicorn](https://www.unicorn-engine.org) as a portable fallback, with an address space per guest and multi-core vCPU support. It starts the release's `/usr/lib/dyld` the way XNU does, lets it map its own shared cache, pages contents in on first touch, and adapts memory layout and platform identity to the cache's platform. Beyond BSD syscalls, Mach traps, MIG routines, launchd, networking, interactive PTYs, and AMX emulation, it loads and executes real kexts directly from the release's kernelcache (`IOSurface`, `IOCryptoAcceleratorFamily`, `FairPlayIOKit`, and `AppleKeyStore` on `VirtualMac2,1`). Warmed machine states (`Machine.Snapshot` / `--save-snapshot`) can be reused both in-memory across batch runs and from `mmap`-backed disk snapshots layered over copy-on-write data and home overlays. Run Go tests under Hypervisor.framework with [`tests/test-hypervisor.sh`](tests/test-hypervisor.sh).
