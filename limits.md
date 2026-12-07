# Limits

What ipswrun cannot run or do yet, beyond the short list in the [readme](readme.md#what-does-not-work), plus cases taken from XNU source without measuring on real hardware. "Fixable" means keeping to the project's rules: no guessed success, nothing keyed to one build, and no replacing Apple's libraries, daemons, or kexts.

The biggest gap is that Apple's daemons do not start unless asked (`--on-demand`), so frameworks silently lose services they expect.

## Ranked limits

| # | Limit | What it blocks | Where in the code | Fixable? |
| --- | --- | --- | --- | --- |
| 1 | Release daemons do not start unless named with `--on-demand` (except `dirhelper` and `containermanagerd`); otherwise a Mach service exists only if provided by `--service`, `--agent`, or `--daemon` ([below](#daemons-on-demand)) | Frameworks lose unstarted daemons; some daemons need missing drivers (`AppleKeyStore`) or unmeasured calls (`tccd` `openbyid_np`, `containermanagerd_system` `Sandbox 5` `flags=0x30000`) | `emulator/launchd.go`, `emulator/build.go` | One daemon at a time |
| 2 | A thread takes signals on kernel return, fault, or preemption quantum (immediately for `setitimer`/`alarm`/`RLIMIT_CPU`; otherwise when its turn ends, limit 6) | Sampling profilers relying on immediate cross-process preemption | `emulator/signals.go`, `emulator/cputimers.go` | Partly |
| 3 | Unknown `socket` domains return `EAFNOSUPPORT`; raw/non-IP/non-local domains beyond those [below](#sockets) are absent | Raw and non-IP/local socket domains | `emulator/sockets.go`, `emulator/udp.go`, `emulator/icmp.go` | Default stays air-gapped |
| 4 | Hardware and kext services beyond the device tree, `IOPMrootDomain` (macOS), `IOResources`-triggered drivers, and lazily loaded `IOSurface`/`IOCryptoAcceleratorFamily`/`FairPlayIOKit` (`MH_FILESET`) are absent ([below](#the-io-registry)) | NVRAM but on `VirtualMac2,1`, HID, display/sensors, MobileGestalt plist keys, the kernel's own IOKit boot but on `VirtualMac2,1` (so `AppleKeyStore` elsewhere), further kexts (`Sandbox`, `AMFI`), pre-fileset iOS 14–15 kexts | `emulator/registry.go`, `emulator/iokit.go`, `emulator/kext.go` | Partly (software kexts reuse EL0 host; boot-loader/hardware facts need image sources) |
| 5 | `MAP_SHARED` file coherence only covers `read`/`pread`/`write`/`pwrite`/`ftruncate`/`truncate`/`open(O_TRUNC)`/`clonefile`; `msync` always advances mtime after mapped writes (measured 3 of 4 times on a Mac) | Other file-I/O paths touching a `MAP_SHARED` file | `emulator/mappedfiles.go`, `emulator/bsd.go` | Yes |
| 6 | Multi-core (`--cpus <n>`) serializes syscall/trap/fault handling under one lock, exposes one performance level (`hw.nperflevels=1`), and is unsupported on Unicorn. On 1 CPU, sending a Mach message to a kqueue-watched port does not mark the sender preemptible | Unicorn multi-core; P/E cluster topology; lock-free parallel syscalls | `emulator/multicore_vm.go`, `emulator/vm.go`, `emulator/threads.go` | Yes (compute already scales) |
| 7 | Missing platforms/devices: `arm64_32`/`armv7k` watches (`Watch1`–`6`, watchOS < 26), `bridgeOS`, iOS < 14, macOS < 11 | Pre-26 watchOS, `bridgeOS`, iOS 12–13, x86_64 macOS | `cmd/ipswrun`, `rangefs` | `arm64_32` needs ILP32 ABI; `bridgeOS` has no public SDK; macOS < 11 has no arm64 |
| 8 | Hosts limited to Apple silicon macOS and glibc Linux (`arm64`/`amd64`); source guests must be built on macOS | Intel Macs, Windows, musl Linux, non-Mac guest builds | `emulator/artifact.go` | Needs pinned `libunicorn` builds / cross SDK |
| 9 | Unmeasured sysctls return `ENOENT` ([below](#sysctls-left-out)) | Guests requiring unlisted hardware/release sysctls | `emulator/bsd.go` | Yes, one value at a time |

## What to fix first

1. **Everyday tool gaps (macOS 27.2.1):** 3 of 529 commands in [tests/commands](tests/commands) differ (`mdfind`, `ps`, `host`). `osascript` with `coreservicesd` stops on root `task_identity_token_get_task_port` (measured only with SIP off); `mdfind` with `mds` traps after losing launchd event streams, `configd`, `opendirectoryd`, and notification centers.
2. **Release-binary startup blockers ([survey below](#survey-of-a-releases-own-binaries)):** sandboxed launchd check-in, host request `227`, `fsctl` requests (`0xc1044a50`, `0x80044a2c`, `0xc1104a71`, `0x80084a02`), `com.apple.network.statistics` source enumeration, and further real kexts (`AppleKeyStore`, `Sandbox`, `AMFI`).

## Calls that stop, and answers that are not a Mac's

Unimplemented syscalls, `fcntl` requests, and Mach requests stop and name themselves (on a Mac, unknown `fcntl` returns `ENOTTY` and unknown Mach traps `SIGKILL`).

- **Logging/telemetry:** `log_data`, `record_system_event`, `oslog_coproc_reg`, `oslog_coproc` stop for root or entitled callers.
- **`work_interval_ctl`:** stops when root/entitled callers create an interval, for unterminated names, workload-by-name, and ops 6–8 with arguments.
- **`coalition_policy_set` / `_get` / `coalition_info`:** background hold does not throttle (entitled behavior measured only in a VM with SIP off); stops for crashed/empty coalitions and `coalition_info` resource-usage buffers; two setter flavors are from source (unmeasured). CLI processes get their own coalition pair (a Mac uses the terminal's); iOS coalition answers follow macOS measurements (unmeasured on iOS).
- **`auditon`, `audit_session_self`, `audit_session_port`:** `auditon` stops for root queries beyond session-by-id, own flags, or audit condition, and for user flag sets; system-session flags and iOS `ENOSYS` (`!CONFIG_AUDIT`) are from source (unmeasured). Only login and system audit sessions exist; unmeasured MIG requests on audit session ports stop.
- **`objc_bp_assist_cfg_np`:** returns `ENOTSUP` (no hardware breakpoint assist).
- **`syscall(num, ...)`:** unknown syscall numbers stop instead of raising `SIGSYS`.
- **`kdebug_typefilter`, `mremap_encrypted`, `chroot` (as root):** stop.

| Call | Limit |
| --- | --- |
| `chown` family | Giving a file to another supplementary group returns `EPERM` (supplementary groups not tracked). Guest executable and devices return `EPERM`. Owners/modes are not enforced on mutations ([below](#files-and-volumes)). |
| `setxattr` family | System files have no xattrs and reject writes; `com.apple.provenance` is not generated. |
| `setattrlist`, `fsetattrlist`, `setattrlistat` | Stop for attributes beyond dates, owner, group, mode, and flags; `FSOPT_RESOLVE_BENEATH` stops on `..` further in or trailing symlinks. |
| `setrlimit`, `getrlimit` | `RLIMIT_NPROC` stays unlimited; non-zero `RLIMIT_DATA`/`RLIMIT_RSS` limits stop (Mac's threshold rule unknown). `RLIMIT_FSIZE` is not enforced on mapped writes, `F_PREALLOCATE`, or `clonefile` (unmeasured); `SIGXFSZ` thread selection and iOS read-only-file truncation are from source (unmeasured). `RLIMIT_NOFILE` excludes shared-cache fds opened by dyld. |
| `fsync`, `sync` | Always 0 on system-volume files. |
| `madvise` | `MADV_ZERO` stops on shared-cache, named shared, or purgeable memory; refusing executable or forked CoW memory is from source (unmeasured). |
| `getpriority`, `setpriority` | Stops on Darwin kinds other than `PRIO_DARWIN_THREAD`/`PROCESS`/`ROLE`; background/role flags do not throttle; stops on service-bundle/driver/legacy process types; sandbox denials and workqueue `EPERM`/QoS `EIDRM` are not enforced. |
| `iopolicysys` | Stops on policies that alter visible file metadata/permissions. |
| `getlogin`, `setlogin` | `getlogin` stops for non-launchd root processes and on iOS until `setlogin` is called (measured in macOS VM, not on iOS). |
| `getdtablesize` | Stops above 10240 (`kern.maxfilesperproc` unknown). |
| `setuid`/`seteuid`/`setgid`/`setegid`/`setreuid`/`setregid` | Saved-ID preservation across `exec` is from source (unmeasured); root has 1 group instead of 16. |
| `getgroups`, `setgroups`, `initgroups` | Non-root processes have only their primary group (iOS daemons load `/etc/group` from docs, unmeasured); `initgroups` does not query a directory service. |
| `execve`, `posix_spawn` (setuid/setgid) | Measured only in a macOS 27.2 VM (not earlier releases or iOS); ignoring script bits and raising both IDs are from source (unmeasured); closed stdio 0–2 reopening and task-port/debugger hardening are not done. |
| `settid`, `gettid` | Stops on `fork`/`posix_spawn`/`execve`, `setuid` family, and `settid_with_pid` from an assumed-identity thread; Mach audit token keeping process IDs is from source. |
| `issetugid` | Does not report taint from `setuid` family changes (only exec of setuid/setgid files). |
| `__mac_syscall` AMFI 90 | Stops for flags > 3; macOS 27 answers used on all releases. |
| `csops`, `csops_audittoken` | System binaries report only the common status bits (`0x26010b01`), omitting per-binary AMFI bits; team-signed binaries or unmeasured flags/entitlements and other ops stop. iOS status is unmeasured (reports valid/ad-hoc/debuggable; team/hash from source). |
| `persona` | iOS/tvOS/visionOS/watchOS `kpersona_pidinfo_audit_token` is unmeasured and returns a synthetic `system` persona (type 4). macOS logged-in persona 1000 (`usermanagerd`) is absent. |
| `getaudit_addr`, `setaudit_addr` | Login session ID is fixed at `100002`, LaunchDaemon initial session (`100000`) is derived from `/sbin/launchd`+XNU source (unmeasured live), iOS `ENOSYS` is from source (unmeasured). Audit UID in Mach audit tokens is 0. New sessions from `setaudit_addr` never expire; sandbox refusal unmeasured. |
| `memorystatus_control` | Stops for root/entitled commands other than 8 (from source + device tree, unmeasured with entitlement; stops on `launchd`), 9–10 (from source, unmeasured), 14–15 (VM-measured), and macOS 28 (stops on iOS, unmeasured); stops for 18, 19, 24. Memory is never short. |
| `process_policy` | Only `(PROCESS, SET, RESOURCE_USAGE, RUSAGE_CPU)` is answered (unthrottled; iOS permission rule from source, unmeasured); all other tuples stop. |
| `proc_rlimit_control` | Kind 2 (`RLIMIT_CPU_USAGE_MONITOR`) stops; kinds 1, 3, 4 keep no throttle/interval state. |
| `bsdthread_ctl` | QoS priority/override settings do not affect scheduling; cluster-parallelism and thread-QoS queries stop. |
| `kqueue_workloop_ctl` | Priorities are ignored and not reported back. |
| `semaphore_create`, `semaphore_destroy` | Semaphores are not real Mach ports (inspecting/messaging stops); destroying a waited semaphore stops. |
| `_exclaves_ctl_trap` (88) | Returns `ENOTSUP` for pre-A18/M4 chips; stops for A18+/M4+ or unknown chips. |

### `fcntl`

- **Range & whole-file locks (`F_SETLK`/`F_OFD_SETLK`/`flock`):** Deadlock detection (1-step among process locks) and lock retention across `exec` are from source (unmeasured). `flock` FIFO serialization resumes once range-lock waiters clear (source keeps it permanently, unmeasured). Unmeasured: `flock` on guest stdio (always `ENOTSUP`) and closing an fd while another thread waits on it. Stops on locks outside home/mounts/system/devices/terminals.
- **`F_CHECK_LV`:** Only checks presence of a code signature at offset 0; team libraries and deeper AMFI checks are unmeasured.
- **`F_NOCACHE`, `F_RDAHEAD`, `F_SPECULATIVE_READ`, `F_PREALLOCATE`, `F_SINGLE_WRITER`:** No host caching/preallocation/throttling effect (`stat` block count does not grow).
- **Open file flags (`F_GETFL`/`F_SETFL`):** Only `O_APPEND` takes effect on regular files. Stops on `O_NONBLOCK` for host-inherited stdio. Unmeasured: `O_LOCK` flag bit (`0x4000`, open locks not taken) and mapped-write accounting.
- **`F_RECYCLE`:** Stops for callers entitled to handle dataless/rapidly-aged files (from source, unmeasured).
- **All other `fcntl` requests** stop.

## `__mac_syscall`

- **Deliberate exception — no confinement:** Applying a sandbox profile (`Sandbox 0`/`1`) succeeds and marks the process sandboxed, but confines nothing; sandbox behavior cannot be studied with ipswrun.
- **Unmeasured / cross-release assumptions:** Policy call numbers and answers were measured on macOS 27.2.1 and applied across releases (only `set_storage_class`, `bastion`, and `protected_volume` are read per release) and to iOS (unmeasured on iPhone). On iOS, `Quarantine` returns `ENOPOLICY` (103, from XNU source, unmeasured).
- **Quarantine:** `87`/`84` omit `com.apple.provenance` (`0x200` flag absent). `180` and `182` (200-byte macOS 27.2.1 struct, unverified on older macOS) derive root queries of `launchd`/`kernproc` from `Quarantine.kext` disassembly (unmeasured as root); `responsibility_spawnattrs_setdisclaim` is not wired.
- **Sandbox:** `15`/`16` on iOS follow iOS 27.2.1 kext disassembly (unmeasured on iPhone; unknown subsystems stop). `28`/`29` (entitled path) are derived from kext/`libsystem_sandbox` disassembly (unmeasured with entitlement). Operation checks (`Sandbox 2`) stop for unmeasured operation names without paths, unknown filter types, or paths > 52 bytes by reference (unmeasured); checks with versioned audit tokens are unmeasured and allowed. `sandbox_proc_getprofilename` stops.
- **Sandbox extensions (`5`/`6`/`7`):** Grant no real permission. Stop on files with flags, in Trash, with unmeasured storage classes ([containers](#containers)), system-volume paths traversing symlinks, non-ASCII paths, non-files, relative/symlink literal paths (`0x2`), or flags other than `0`, `0x2`, `4`, `0x10`, `0x30000`.
- **Builtin profile names (`Sandbox 22`):** Read structurally from the kernelcache (unverified on macOS < 27; assumes first table when `autobox` test table is present). Failed reads are not cached.
- **Storage class (`260`/`261`/`264`):** Measured only with SIP off; root always succeeds regardless of entitlements; user checks stop.
- **Protected volume (`rootless_protected_volume`):** Stops on iOS, custom `--mount` paths, and semaphore/NECP/fsevents fds; overlong paths return `ENOENT` instead of `ENAMETOOLONG`.
- **Bastion (`XProtect`):** Accepted and ignored without validating compiled profile bytes; stops on iOS (unmeasured).
- **Trust caches (`AMFI 95`):** Measured on macOS 27.2.1 only; stops for code found only in the system cryptex, Rosetta, exclave, or recovery trust caches.
- **All other policies, ops, and unknown builtin profile names** stop.

## The I/O Registry

Only the restore image's device tree (`IODeviceTree`), `IOPMrootDomain` (macOS), `IOResources`, and lazily loaded real kexts below are present.

- **Omitted boot-loader & all-zero properties:** Boot-loader placeholders and all-zero properties in the image are omitted (measured on Mac15,9: 49 of 189 zero properties are filled at boot, so legitimately-zero properties like `has-exclaves` are also omitted; `pmap-io-ranges` is shorter than live). Exception: macOS keeps `/chosen/osenvironment` (unmeasured on iOS), `/chosen/chip-id` and `board-id` come from `BuildManifest`, and `unique-chip-id` is synthesized on iOS/kin or with `--identity`. Rules for zeros and device name are unmeasured on iOS.
- **Missing runtime/hardware entries:** No serial number or `boot-uuid` without `--identity`; no platform UUID on macOS without `--identity`; empty `/options` (NVRAM); no boot-loader `/chosen` children; no `IOKitDiagnostics` / `OSPrelinkKextCount` (single-property queries stop); entry order follows the raw device tree rather than live XNU order.
- **`IOPower:/` (`IORootParent`):** Only answers the 5 encoded identity properties when `--identity` is set (macOS only; stops on iOS and for any other query).
- **`IOPMrootDomain` (macOS only; absent/unmeasured on iOS):** State never changes; unmodeled properties, recursive property queries, and non-`powerd` property writes stop; opening with properties, sleep-assertion/lid omissions, and `powerd` writes are from source (unmeasured); non-desktop lid models stop; plane walks from it stop.
- **Unloaded drivers & plane walks:** Device-tree nodes stay generic `IOService` instances with incomplete retain counts; `@location` lookups (`2809`) on nodes with omitted `reg`/`AAPL,unit-string` and superclass queries (`2860`) for unmodeled classes stop. `IOResources` only answers matching/class/root property publish (entitled publish and driver start order are from source, unmeasured); of the resources the kernel publishes as it starts only `IOKit` and `IOBSD` are counted, and a driver waiting for another stops. Drivers on `IOResources` start when a program or a kext first looks for them (by class, or a resource of that name), not at boot. `IOResources`-started drivers match only their exact class (plus `IOCoreSurfaceRoot` for iOS's `IOSurfaceRoot`, whose runtime `setName` is not in `__PRELINK_INFO`), have no plane location, and on stripped iOS are verified for `IOSurface` and `FairPlayIOKit` startup/`IOServiceOpen` (not `FairPlayIOKit`→`fairplayd` RPC). Walks leaving `IODeviceTree` from non-root/non-device nodes stop.
- **The kernel's own IOKit boot (platform expert, root power domain, NVRAM, drivers on `IOResources` such as `AppleKeyStore`):** only on `VirtualMac2,1`, the one device whose NVRAM layout is known (measured in a Virtualization.framework VM); on a Mac or an iPhone the platform expert is not started and a driver that needs it does not start.
  - The virtual platform's config register answers only register 1, the strong identity, and has none to give (`ENOENT`): it is the host's Apple-certified key, which only Apple's entitled Virtualization service is given (`lskdd`). So `AppleVirtualPlatformIdentityService` does not start, and nothing vouches for the device (IDS registration for iMessage). Any other register stops.
  - Which NVRAM bank a store written more than twice keeps in use (the newest generation) is from the format, not measured.
  - A kernel thread's process and credentials are left empty; a kext that reads them gets zeros.
  - `AppleKeyStore` opens and runs its keybag code over the xART, whose effaceable storage (`AppleNVMeEAN`) is on the auxiliary storage, a virtio block device (`0:8:0`) behind the PCIe host (`pcie@30000000`, MSI-X through the GIC). A new data volume's EAN is formatted as a restore does, but without the restore's AP ticket (`aptk`) or the system keybag an install leaves in the xART (no D-key).
  - There is no `loginwindow` (it needs `WindowServer`): before the run's program starts, the user, whose password is empty, logs in as the release's `security` does it (`unlock-keychain`, or `create-keychain` on a new home), which has `securityd` and `applekeystored` load or make the user's keybag and unlock it, as measured in a VM. `loginwindow`'s own login (`AKSIdentityLogin`), a password, and what else a login starts are not done.
  - The virtio block device stops on a read into a buffer the driver did not mark device-writable, and on legacy INTx (only MSI-X is modelled). The other processors are not booted, and of the platform's devices only the AES engine, the GIC (as `hv_gic` reports it) and the PCIe host with the auxiliary storage are modelled.
- **Notifications:** `io_service_add_notification_bin` delivers existing matches only (no later arrivals). `io_service_add_interest_notification_64` delivers events only from a service a kext runs, none from the services the host models (missing `IOPMrootDomain`'s initial message).
- **Real kext execution (`IOSurface`, `IOCryptoAcceleratorFamily`, `FairPlayIOKit`):**
  - Only `MH_FILESET` kernelcaches (macOS 11+, iOS 16+); pre-fileset iOS 14–15 and further kexts (`Sandbox`; `AMFI` but to answer the entitlements a kext asks of a credential; `AppleKeyStore` but on `VirtualMac2,1`) are not supported.
  - On a kernelcache without symbols where the kernel's `lck_mtx_sleep` and `assert_wait` are not found, the threads kexts start do not run.
  - Of the kernel's locks only an `IORecursiveLock` (a work loop's gate) is waited for when another thread holds it; an `IOLock`, `lck_mtx` or spin lock is taken at once, as no two of the kexts' threads run at the same time.
  - Broken/untested releases: iOS 18.0 panics in `zone_require`; macOS 12.0.1 is untested (`12.6` starts `IOSurfaceRoot` and `FairPlayIOKit`, though `iosurface` has not been run to completion offline due to a missing `ExtensionFoundation` range); stripped iOS releases other than 18.7.12 and 27.2.1 (and `FairPlayIOKit`→`fairplayd` RPC on iOS) are untested.
  - Unpatched kernel functions execute against an absent kernel; on stripped kernelcaches, unfound thread-call/event-source hooks are accepted and never run, and the kext's own `OSKext` handle returns 0 for every method.
  - **Deliberate exception (`IOAESAccelerator`):** Hardware UID key slots (`0x899`–`0x89c`) are inaccessible silicon fuses, so `performAES` derives a deterministic per-machine key from `hostUUID` (using `IOAESKeyData` offsets `+32`/`+36` from `IOCryptoAcceleratorFamily` disassembly).

## Survey of a release's own binaries

Surveys run every Mach-O directly in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/libexec` with no arguments under `--missing` on Hypervisor.framework (not cross-checked on Unicorn).

- **macOS 27.2.1 (`26B131`, 1,293 binaries, 60s limit):** 18 hit missing calls (5 sandboxed launchd check-in: `notifyd`, `applekeystored`, `endpointsecurityd`, `locationd`, `nlcd`; 2 `fsctl`: `apfs_unlockfv` `0xc1044a50`, `spotlightknowledged.updater` `0x80044a2c`/`0xc1104a71`; 2 host request `227`: `meminfo`, `zprint`; 1 each: `nettop` nstat `1002`, `graphicssession` `auditon`, `duetexpertd` IOKit `2866` / Mach `1073742534`, `icloudwebd` sandbox ext, `sandboxd` `Sandbox 89`/`31`, `su` `getauid`/`getlogin`/`EndpointSecurity 24`, `system_profiler` `IOResources 2888`, `top` host `419`, `TouchBarServer` task `3229`). Against a macOS 27.2 VM, 102 of 1,289 end differently (29 exit vs wait, 26 different status, 12 missing call, 10 wait vs exit, 9 trap vs wait, 5 `abort_with_payload` vs wait, 11 other).
- **Mach routine names** in diagnostics come from XNU `.defs` (unchecked against live runs). `host_get_special_port` stops outside 0, 1, 2, 4 and registered services.

### iOS 27.2.1 (iPhone15,2)

- **448 binaries (20s limit, not compared with an iPhone):** 8 hit missing calls (`meminfo`/`zprint` host `227`, `ltop` `ledger`, `managedassetsd` `fsctl 0x80084a02`, `spotlightknowledged.updater` `fsctl 0xc1104a71`, `nlcd` sandboxed check-in, `polarisd` `mlock`, `runningboardd` `memorystatus_control 28`).
- **MobileGestalt:** `com.apple.MobileGestalt.plist` keys (`MarketingName`, screen dimensions, `DeviceSupportsFaceID`) and boot-loader IDs (`ChipID`, `BoardId`, `DieId`, `UniqueDeviceID`) return null/fallbacks.
- **Keychain:** Entitled `SecItemAdd` fails with `errSecNotAvailable` (`-25291`) without `AppleKeyStore`; it runs only on `VirtualMac2,1` ([the I/O Registry](#the-io-registry)).
- **Buffered output cap:** Multi-release runs and auxiliary guests cap captured stdout/stderr at 64 MB.

## Everyday tools

3 of 529 commands in [tests/commands](tests/commands) (`macOS 27.2.1`) differ from a Mac (tracked in [tests/commands/known.tsv](tests/commands/known.tsv)):

- **`host`:** air-gapped without `--network`.
- **`mdfind`:** needs `mds`; with `--on-demand '*'`, `mds` traps and `containermanagerd` hits unimplemented calls.
- **`ps`:** lists only processes with a terminal (non-interactive runs have none).
- Also note: copying `/bin/ls` runs here (killed by macOS policy); `com.apple.provenance` is not attached to created files.

## Files and volumes

- **Permissions & ownership:** Only `open`, `access`, directory-write/sticky checks, and path traversal enforce guest modes; `unlink`/`rename`/`mkdir`/`chmod` etc. run as the host user, so non-root can mutate where a Mac refuses and root is never refused. Set-group-ID under `/tmp`-like dirs may be dropped by the host OS. Changed owners on a kept data volume are lost across renames/copies (keyed by host inode). Directory-move write-permission check is omitted (from source).
- **Protection classes & `fsctl`:** Measured only as a non-root user on macOS 27.2.1 (not root or iOS; root mode-bypass and device `ENOTTY` are from source, unmeasured). Protection classes are not enforced; no `EBUSY` on unflushed files; without a data volume, `/Library` reports class 3 instead of 0. `FSIOC_GET_GRAFT_INFO` stops on cryptex/Preboot files and iOS. `HFSIOC_SET_HOTFILE_STATE` moves nothing, stops on `ffsctl`/options, and is unmeasured on iOS. Stops on `O_DP_GETRAWENCRYPTED`, symlink/non-volume classes, root setting class on system volume, negative timeout parts in `F_OFD_SETLKWTIMEOUT`, and all other `fsctl` requests (including APFS `0x80084a02` and `0x80044a2c`).
- **`/dev/fsevents`:** Absent on iOS (unmeasured). While watched, stops on: mutations to hard-linked files (and unlinking the last link of an open written multi-link file), creating >2 hard links or hard links to symlinks, paths traversing directory symlinks or differing in case, `fclonefileat`, `setattrlist` beyond mode/flags/times, `open_extended`, unmeasured `fsctl`s, `O_RDONLY|O_TRUNC`, renaming over an open written file, `MAP_SHARED` writable files, `kevent`, non-blocking reads, and `select`/`poll` for non-read events. Multi-link history does not persist across data-volume runs; events wake immediately without coalescing. From source (unmeasured): `SA_RESTART`, socket bind silence, 9th-watcher refusal, concurrent-read refusal, Apple-only paths, and queue-drop on overflow.
- **ACLs:** Evaluation (`kauth_acl_evaluate`), owner/root set rules, symlink non-inheritance, and resolver signal wakeup are from source (unmeasured). Kept in memory only (not persisted or read from image). On macOS, stops on user/non-member-group entries (needs `opendirectoryd`) and granular directory-write entries; also stops on `getattrlist` security for ACL files, `clonefile` of ACL files, and "no list" security records on ACL files. Directory creation/removal does not enforce ACLs.
- **File flags (`chflags`):** Kept in memory only (not persisted across data-volume runs; data-volume template flags not read). `SF_RESTRICTED`/`UF_DATAVAULT` behavior measured with SIP off (unmeasured with SIP on and on iOS); user vault denial covers only `lstat`/`stat`/`getattrlist`/`open`/`access` (not xattrs/`realpath`/links; `getattrlistbulk` unmeasured). Stops on `UF_COMPRESSED` with `com.apple.decmpfs`, user mutations of restricted/vaulted files, system flags set by root beyond `SF_RESTRICTED`/`SF_NOUNLINK`, and immutable/append-only/tracked flags. On Linux hosts, birthtime falls back to mtime. User non-owner refusal is from source (unmeasured).
- **Symlinks & path resolution:** `access`, `chdir`, and exec through out-of-mount symlinks return `EACCES`. `open(O_SYMLINK)` under home/mounts follows the target instead of opening the link itself. Self-referential full-path links return `EACCES` instead of `ELOOP`; `lstat`/`readlink` with `..` resolve lexically; `unlinkat` on a dir ending in `..` does not return `EINVAL`; creating under unmounted `/Library` or `/private/var` returns `ENOENT` instead of `EACCES`; trailing `/` is unmeasured on `chmod`/`chown`/`link`/`symlink`/`truncate`/attr calls; `lseek` on directories stops on `SEEK_CUR`/`SEEK_END`.
- **Directory modes (`getattrlistbulk`):** Group/other and non-owned root directory modes follow the host; only primary group is checked. Unreadable/unsearchable owner dir modes and symlink modes are in-memory only (not persisted across runs). Stops on `getattrlistbulk` asking for both kinds and inode numbers on an unsearchable dir, or on a host-unsearchable root dir.
- **System dirs & `/dev`:** `/dev` lists only implemented devices and open PTYs (`/dev/ptmx` unlisted); `/Users` has only the guest home; `/dev/null`/`zero`/`random`/`urandom` report host device numbers. `/dev/fd/*`: `statfs` reports root instead of `devfs`; `*at` calls fail with `ENOENT`; `stat` reports target mode instead of fd open mode; `access` only measured on read-write fds. On iOS, `/private/etc/passwd` and `/dev` ownership/modes and `access`/`open` system-volume errors are unmeasured.
- **`fsgetpath` / `openbyid_np`:** Only finds files previously looked up during the run; system-binary/entitlement check is from source (measured only with SIP off).
- **`clonefile`:** Copies bytes rather than sharing blocks; stops on FIFOs or sockets.
- **Volumes (`statfs`/`getfsstat`):** Reports only `/`, `/System/Volumes/Data`, and `Preboot` (absent on macOS 11–12), with legacy `/dev/disk1` names; `/System/Volumes/Data` is an empty dir; macOS 27.2.1 flags are reused on older releases; iOS reports one unflagged `Macintosh HD` volume (unmeasured); `--mount` paths report root's `statfs` while still being distinct filesystems (`EXDEV`).

### The data volume

- **No `/System/Volumes/Hardware`:** Empty directory (factory activation data is in no image); `mobileactivationd` traps.
- **iOS/tvOS/visionOS/watchOS:** No `firmlinks` or Data template; `/private/var` starts as shipped in the root filesystem without first-boot artifacts.
- **Defaults:** `/etc/localtime` stays `US/Pacific`; `/private/var/select/sh` is absent (so `/bin/sh` warns and falls back to `bash`).

## Processes, tasks and ports

- **`kern.proc` / `proc_listpids` / `kern.procargs2`:** Excludes `kernel_task` and unstarted daemons; `kern.proc` priorities/sizes/terminal are zeroed; `proc_listpids` keeps birth order rather than exec/exit order (from source) and stops on terminal/traced filters; `kern.procargs2` for `launchd` is from source (unmeasured as root) and omits Mac-specific keys like `security_config`. PIDs are never reused in a run.
- **Cross-process task ports (`task_read_for_pid`, `task_inspect_for_pid`, `task_name_for_pid`, `task_identity_token_get_task_port`):** `launchd` has no task port (asking stops, breaking `ps -A`/`ps ax`/`ps -p 1`). Root entitled paths come from source or a SIP-off VM (unmeasured with SIP on or on iOS). Only `task_info`, `mach_vm_region`, `task_threads`/`thread_info` (read port), `task_info` (inspect/name ports), and `mach_vm_map` (control port from identity token) work; all other requests stop. Read ports do not reject task-only mutations (`mach_port_*` ignores target task). `thread_info` stops on unmeasured wait states; threads that have not run yet report running.
- **Task & port metadata:** `mach_port_names` stops on other tasks; `mach_port_mod_refs` dead-name send-right release and dead-name/notify bits are unmeasured. Bootstrap port is still a raw number. `task_get_special_port` stops on inspect/read/daemon ports; `task_restartable_ranges_synchronize` is from source and never triggers (no async thread preemption inside ranges); `vm_purgable_control` never purges. `mach_ports_lookup` stops if receive buffer is not 64 or 72 bytes. `mach_port_get_attributes` stops on flavors beyond receive status/qlimit and on invalid unguard values; queue limits do not block senders.
- **Host / processor info:** `host_info` reports 8 GiB (`memory_size` low 32 bits = 0); `host_processor_info` returns zero CPU ticks and stops on ARM stat/PM/temp flavors (`0x10000001..4`); `host_get_special_port` stops outside 0, 1, 2, 4.
- **Exceptions & policies:** Non-fault exception ports (`RESOURCE`, `GUARD`, `CORPSE_NOTIFY`) are never raised; `thread_set_policy` always returns `KERN_INVALID_ARGUMENT`. `thread_info` reports synthetic time-sharing priority 31 and 0 CPU share; `thread_policy_set`/`task_policy_set` do not affect scheduling (unmodeled flavors stop; `task_policy_set` stops on iOS, unmeasured).
- **`proc_pidinfo` / `proc_info_extended_id` / `proc_track_dirty`:** Unimplemented `proc_info` flavors stop; `PROC_PIDLISTFDS` includes dyld's shared-cache fds and stops on >25 initial fds or `launchd` as root; `PROC_PIDPLATFORMINFO` is unmeasured on iOS; unique PIDs/versions are machine-local and stop on UUID-less binaries; `rec_execcnt` uses audit-token version (unverified). `proc_track_dirty` never jetsam-kills, stops on other/dead PIDs and immediate-exit flag `0x20`, and resets on `exec` (unmeasured).
- **Memory (`mach_vm_region`, `mach_vm_reallocate`, `mincore`, reclaim ring, `mmap`):**
  - `mach_vm_region` supports only 64-bit basic flavor; adjacent mappings are never coalesced; shared-cache code reports `r-x` (Mac reports `r--`); dyld is a separate region; `minherit` copy-on-shared-file is unmeasured.
  - `mach_vm_reallocate` stops on file/shared/purgeable memory or hints > 1; stays in place whenever room exists.
  - <a id="mincore"></a>`mincore` stops on untouched file/cache pages, writable file pages, forked pages, and shared/purgeable memory.
  - Reclaim ring (`4822`/`4823`/`4826`/`4828`, trap `63`) never reclaims under pressure; macOS 26.0 112-byte header and iOS disabled behavior are from source (unmeasured); stops on invalid ring/unmapped spans.
  - Anonymous `mmap` stops on purgeable or superpage flags; guest VA space is 44-bit (macOS ≤ 15 `malloc` nano-zone warns if run without `MallocNanoZone=0`).
- **System V & POSIX IPC:** SysV (`shm`/`sem`/`msg`) uses fixed boot limits, wakes waiters FIFO instead of all-at-once, omits `shmsys`/`semsys`/`msgsys`, zeroes kernel-pointer padding in `IPC_STAT`, and stops on iOS (built without SysV per source, unmeasured); permission checks and semaphore count cap are from source (unmeasured). POSIX (`sem_open`/`shm_open`) group/other modes and `EINTR` are from source (unmeasured); stops on >1 GiB shm, `O_TRUNC` on zero-size shm, and world-writable `sem_unlink`.

## Daemons on demand

- **Activation & triggers:** Only Mach service lookup, `RunAtLoad` (for `--on-demand`-named jobs only), and Unix-path `Sockets` (daemons only, no agents, no restart after exit, no inet sockets; backlog unmeasured) start jobs. `KeepAlive`, `LaunchEvents` triggers, and non-`System` `LimitLoadToSessionType` are ignored. Jobs referencing users missing from `passwd` (`dslocal` not read) or missing executables are skipped. `XPCServices/*.xpc` supports only `System`/`User` bundles listed in `SystemLibraryTreeState` (no `Application` bundles, `JoinExistingSession`, `_MultipleInstances`, sandbox profiles, or custom accounts).
- **Domains:** Only the system domain and one guest-user domain exist (root always uses system, unlike `sudo`); `--agent`/`--daemon` services are visible in all domains and lack `XPC_SERVICE_NAME`/`XPC_FLAGS`.
- **Launchd routines** <a id="launchd"></a>:
  - Routine `206` (`bootstrap_check_in`): stops for sandboxed callers (profile not parsed); 7 of 2,017 plist names differ from live macOS; wrong-name check-in by a job and all of iOS are unmeasured.
  - Routine `204` (`bootstrap_register`): hiding from other processes is unmeasured.
  - Routine `100` (`launch_msg` old check-in): stops for agents, non-System sessions, socket daemons, restarts, non-job root/background processes, and flag-supplied daemons.
  - Routine `101` (`launch_socket_service_check_in`): unhandled for launchd jobs.
  - Routines `400`/`401`/`403`/`406` (events): nothing publishes or subscribes to event streams (`406` reply ports are held forever); `400` stops on flags/rights; `401` plist-daemon shape comes from `libxpc` disassembly and stops on unsupported plist types.
  - Routine `301`: unanswered for launchd jobs (unmeasured).
  - Routine `712` (job attrs): services are sorted alphabetically (not launchd's order); stops on unknown process types, iOS, flag-supplied daemons, or missing/multiple jetsam tables.
  - Routine `811` (loaded/enabled): reflects only jobs started in this run and ignores disabled overrides/`Disabled` keys; stops on other domains.
  - Routine `904` (iOS user sessions): derived from `/sbin/launchd` disassembly (unmeasured on iPhone).
  - Routine `906` (service stats): entitled path from `/sbin/launchd` disassembly (unmeasured); `905` unimplemented.
  - Routines `1001`/`1004`/`1008` (job manager): measured only in SIP-off macOS VM (unmeasured on iOS); no dynamic job submission; stops on exited/non-plist jobs; non-exit/signal termination unmeasured.
- **Specific daemons & helpers:**
  - `logd` / `kext_request`: reports only the kernel itself (no loaded kexts, slide 0); other `kext_request` queries stop; untested on iOS.
  - `opendirectoryd` / `identitysvc`: measured only in SIP-off VM (cap 10,000 from source); kernel never sends lookup requests to its workers (worker reply stops).
  - `authd` / EndpointSecurity (`25`/`26`): no ES clients; stops on iOS.
  - `audiomxd`: loops on `com.apple.BluetoothServices` (refused 1102) until its unread datagram socket hits the kernel buffer ambiguity and stops.
  - `detached` session: background exception port receives nothing; other request kinds stop; unmeasured on iOS.
  - `host_set_atm_diagnostic_flag`: entitled path measured in VM only; no guest exercises it.
  - **Workloop ownership:** stale/invalid wait/wake flag mismatches are not rejected; kernel record visibility is from source (unmeasured).
  - **Containers & storage-class tokens** <a id="containers"></a>: `secinitd` requires `--on-demand` for `secinitd`, `containermanagerd*`, and `trustd*`. Storage-class numbers are assigned dynamically from `04` (differ from a booted Mac); SIP-on zeroed classes are numbered here; root home class and container creation were measured only with SIP off (enforcement unmeasured); stops on Trash, ambiguous app folders, `--mount` files where the map checks volume, macOS 11–12 (different map format), and iOS container/guarded-home paths (unmeasured on iOS).
  - **NECP:** Session policies are stored and never enforced (conditions/no-fork from source, unmeasured); stops on actions beyond add/apply/order, route-rule policies, non-`fstat` ops on session fds, non-root system callers, and unimplemented `necp_client_action` codes.
  - **Skywalk nexuses:** Pipes are registered/instantiated only (unused); stops on flow switches, netifs, unentitled root, `__nexus_get_opt`/`_set_opt`, channels, `ioctl`; `kevent`/`select`/`proc_info` and iOS are unmeasured.
  - **Daemon stdio:** `--on-demand` stdout/stderr is shown only with `--trace`; plist log-file keys are ignored.

## Starting programs

- **Parent PID:** The main guest's parent is pid 1 (`launchd`), not a shell (`xpcproxy` exits 66 instead of 78).
- **Fork memory:** Eagerly copies all touched pages instead of copy-on-write; exited processes retain memory until the run ends.
- **Malformed Mach-O:** Faults instead of returning `EBADEXEC`/`SIGKILL` (only empty load commands measured).
- **Specific binaries:** `scsid` as non-root waits forever (driver only started by root); `watchdogd` traps without `IOWatchdog`; `kernelmanager_helper` traps on copied `AppleKextExcludeList.kext` signature check (cause unfound); `kernelmanagerd` traps on `/var/db/KernelExtensionManagement/Staging` as non-root.
- **Inheritance & spawning:** Thread I/O policy across `exec`/spawn is unmeasured. `POSIX_SPAWN_SETEXEC` skips orphaned-pgrp checks. `O_CLOFORK` `F_GETFD` after `exec` is unmeasured. `waitid` collapses core-dump exits into killed, stops on macOS option `0x40` and nil `siginfo`; concurrent-reap `ECHILD` is from source (unmeasured). Stops on unmeasured `posix_spawn` flags (e.g. `POSIX_SPAWN_START_SUSPENDED`), port actions, and `wait4` pgrp/other options.
- **Pseudo-terminals:** `select` on `/dev/tty` returns nothing (measured only when empty). Stops on: master/reopen after revoke, `TIOCSCTTY` on master/`/dev/tty`, master open without `O_NOCTTY` by session leader, `TIOCNOTTY`, `VDSUSP`/XON/XOFF/discard/status keys, non-default `VMIN`/`VTIME`, tab expansion, canonical-mode toggle with buffered input, >1022 unread bytes, echo with 1024 unread master bytes, read-only/write-only master open, blocking slave open after master close, `MDMBUF` hangup, and unmeasured output flags/`ioctl`s. From source (unmeasured): `TCSADRAIN`/`TCSAFLUSH` waiting, non-`ECHOE` erase, `ECHOK`-only kill, `VEOL2`, zero speed, immediate flush on master close, lowest-free PTY number, cross-session `EPERM`, `CLOCAL` silence, and post-revoke ops. Device numbers are unmeasured on iOS; `stat` times are zero; exiting processes do not drain PTY output.

## What a process has used

`getrusage` and `proc_pid_rusage` reflect the emulated CPU (slower, 16-page fetch granularity, clock paused during host downloads); signal counts and involuntary context switches are reported as 0.

## Pipes

- `fstat` inode numbers are synthetic; pipe ends cannot be passed over `SCM_RIGHTS` (only inherited); `O_ASYNC` and low-memory pipe shrinking are absent.
- **Named pipes (FIFOs):** `select`/kqueue behavior is from source (unmeasured); open FIFO fds reject `fchmod`/`fchown`/xattr calls and report minimal `fstat` after unlink.

## Sockets

- **Local stream & `socketpair`:** Stops on `SO_SNDBUF`/`SO_RCVBUF` > 8 MB, `recvfrom` address, `sendto` address, zero-byte send, `MSG_WAITALL` with `O_NONBLOCK`, `LOCAL_PEERUUID`/`LOCAL_PEEREUUID`, setting peer options, `O_ASYNC`, unmeasured options, binding/listening on a pair, binding an accepted socket, and reconnecting after peer close. Peer cred/PID/token options are unmeasured on iOS (`kevent` counting as use is from source). On standalone local stream sockets, non-mount paths return `EACCES` (unmeasured), connect does not check socket-file write permission, and `ENOTSOCK`/`EOPNOTSUPP`/`ENOTCONN`/empty-readiness/`ECONNABORTED` are from source (unmeasured).
- **`SCM_RIGHTS` (`sendmsg`/`recvmsg`):** A socket sent over itself and closed leaks. `EINVAL` for sending kqueues and checking control data only when writable are from source (unmeasured). Stops on addressed `sendmsg`, 0-byte fd pass, `MSG_PEEK`/`MSG_WAITALL` across fds, and fd-table overflow.
- **Local datagrams:** Stops on `SO_RCVBUF` > 1 MB, `SO_SNDBUF`, `SO_NP_EXTENSIONS`, `shutdown`, `SCM_RIGHTS`, 0-byte recv, `MSG_WAITALL`, blocking recv after peer close, unmeasured options, and bound paths > 224 bytes. Queue capacity between the 256-byte and 512-byte mbuf builds stops once ambiguous (~10 small unread datagrams). Peer-close error propagation and `ENOTSOCK`/`EPROTOTYPE`/`ECONNREFUSED` are from source (unmeasured); kqueue does not report peer close.
- **Loopback TCP:** Fixed buffer sizes (`146988`/`408300`, no autotuning); sequential ephemeral ports from `49152`; resets and non-blocking `ECONNREFUSED` appear immediately rather than asynchronously; keepalive options do nothing. From source (unmeasured): reset freeing ports immediately, 30s `TIME_WAIT` duration, read error after non-blocking refusal, and `EINVAL` on options after refusal. Stops on: `127.0.0.0/8` beyond `.1`, `TCP_INFO`/`TCP_CONNECTION_INFO` on loopback connections (unconnected/listening sizes use macOS 27.2.1 layout on all releases), `TCP_CONNECTIONTIMEOUT` > 100000s or on non-fresh sockets (retention from source), root ephemeral port < 1024, IPv6 self-connect/mapped-listen/cross-family/non-loopback scope, dual-stack reuse conflicts, unmeasured IPv6 options (`IPV6_UNICAST_HOPS`/`TCLASS` bounds from source), multiple listeners on one port, `SO_REUSEPORT` on active/lingering ports, connecting to non-listening or full-backlog ports, `SHUT_RD` with excess in-flight data, non-zero `SO_LINGER` wait, `MSG_OOB`, oversized send to closed peer, `SO_SNDBUF`/`SO_RCVBUF` sets, `SO_NP_EXTENSIONS`, `connectx` with source/data/flags, non-fd ancillary data, and unmeasured options/`ioctl`s.
- **UDP:** Loopback delivery is synchronous; `ECONNREFUSED` fires more consistently than on a Mac; low-water marks do not throttle; multicast goes over loopback only and only when explicitly set (unmeasured on iOS); raw sockets return `EPERM` (user) / `EACCES` (root, unmeasured). From source (unmeasured): error-driven kqueue readability and 2–3 byte `SOL_SOCKET` `EINVAL`. Stops on: `FIONREAD` with queued datagrams, buffer-drop pressure, multi-socket port delivery, IPv4 port 0, connected send to mismatched peer, multicast without interface or on external interface, unmeasured `sendmsg` control data, `IP_PKTINFO` (non-zero), `SO_DELEGATED_UUID`, `IPV6_RECVHOPLIMIT`/`TCLASS` after `IPV6_2292PKTINFO`, `SO_TIMESTAMP`/`IP_RECVTOS` on TCP `recvmsg`, flags beyond `MSG_PEEK`/`MSG_DONTWAIT`, `shutdown(SHUT_RDWR)`, unmeasured dual-stack binds, root ephemeral < 1024, disconnecting IPv4-mapped IPv6, `SO_NP_EXTENSIONS`, and unmeasured options/`ioctl`s.
- **Kernel event, routing & control sockets:**
  - `SYSPROTO_EVENT`: only reports loopback `SIOCAIFADDR` (numbered from 1; `SO_NREAD` from source, unmeasured); stops on `SIOCGKEVID` before any event, vendor-by-name, buffer overflow, `MSG_WAITALL`, buffer > 8 MB.
  - `PF_ROUTE`: only handles loopback `SIOCAIFADDR` and `configd`'s loopback/multicast (`224.0.0.0/24`) route add/delete (unmeasured on iOS); routing table reads (`NET_RT_DUMP` etc.) return `ENOENT`; other messages, `shutdown`, `accept`, `sendmsg`, and unmeasured options stop.
  - `SYSPROTO_CONTROL`: only `com.apple.netsrc` (id 1; counts start at 0, non-blocking connects counted immediately, `::1` ordered before `127.0.0.1`), `com.apple.network.statistics` (id 2; root/entitled system queries return no stats; entitled check unmeasured; all other requests stop; unmeasured on iOS), and `com.apple.net.netagent` (measured SIP-off VM only, unmeasured on iOS; agents are stored only and ignored by NECP; token queries/nexuses/groups stop; length checks from source). Other control names, >36-byte requests, blocking/addressed recvs, flags, and unmeasured options stop.
- **Misc:** `EVFILT_SOCK` stops on non-TCP; `readv`/`writev` with 0 iovecs returning `EINVAL` on files is from source (unmeasured); `fpathconf` stops on unmeasured limits.

### TCP beyond the machine

With `--network` (tested manually, not in `tests/matrix.sh`):

- **Buffering & timing:** Guest TCP buffers stack on top of host buffers; resets while not reading surface on the next syscall rather than `poll`/`kevent` (dropping unread host bytes); closing a socket with pending host writes delays reset; run shutdown waits up to 5s to drain host writes; `com.apple.netsrc` counts only loopback connections.
- **External interface & DNS:** On macOS hosts, the external interface comes from the host (omitting MAC address/signatures; `SIOCGIFCONF` lists `lo0` only; interface marks are guest-only); on Linux hosts, the external interface is absent and querying it or `TCP_INFO` stops. DNS is served directly by ipswrun (not the release's `mDNSResponder`): macOS hosts omit interface/cache/negative-TTL metadata; Linux hosts use the host resolver with 60s TTL and answer only A/AAAA.
- **Unmeasured / Linux:** Post-connect async `ECONNREFUSED`/`EHOSTUNREACH` (from source; host firewall stealth mode) and real IPv6 external connections (unit-tested only). Linux host path is untested: unknown Linux errnos stop, socket buffer sizes report doubled, and `TCP_CONNECTIONTIMEOUT` stops.
- **UDP `SIOCGCONNINFO`:** Stops outside fresh IPv4 or connected outbound sockets; pending errors omitted; unmeasured on iOS.
- **Stops under `--network`:** External listening/binding (`EADDRNOTAVAIL`); outbound connect from an already-bound socket, to `::ffff:a.b.c.d`, scoped IPv6, or family-less addresses; `shutdown`, blocking recv, and unmeasured `getsockopt`/`setsockopt` while connect is in progress; reusing a socket after immediate outbound connect failure.

### A machine with no network

Without `--network`, only `lo0` exists (`127.0.0.1`, `::1`, `fe80::1`; unmeasured on iOS):

- **Stops:** UDP to `224.0.0.0/4` or `127.0.0.0/8` (beyond `.1`), TCP to `127.0.0.0/8` (beyond `.1`), outbound send/connect from a loopback-bound/connected UDP socket, and `connectx` with `SAE_ASSOCID_ANY`/non-blocking ID or on UDP.
- **Interface list (`NET_RT_IFLIST*`):** Packet/byte counters are 0; mDNS multicast groups absent; `--network` does not add the host's external interface; `NET_RT_DUMP` etc. return `ENOENT`; root writes to the list stop; unmeasured on iOS. `ioctl`s stop outside `ifconfig lo0`, loopback `SIOCAIFADDR`, interface marks (SIP-off VM only), and `SIOCSDEFIFACE_IN6`/`SIOCGDEFIFACE_IN6` (no route created; invalid index < max stops; unmeasured on iOS); neighbor timeout is fixed (from source); all interface `ioctl`s on TCP sockets stop.

## Signals

- **Interruptible waits:** Threads blocked in `pthread_mutex_lock`, `mach_msg`, or workqueue park are not interrupted by signals.
- **Faults & context:** Unknown instructions stop instead of raising `SIGILL` (except AMX state faults); `esr` is omitted in fault contexts; `ucontext` flags omit chip-specific bit `0x1000` and assume no PAC pointers.
- **CPU timers (`ITIMER_VIRTUAL`/`ITIMER_PROF`/`RLIMIT_CPU`):** Cannot distinguish user vs kernel time; signals target the process rather than the burning thread; `RLIMIT_CPU` reset on `exec` is from source (unmeasured); timer-stepping mode lingers 0.1s after cancellation.
- **Stops:** Job-control stop signals (also unmeasured in `sigwait`), `kill(-1, ...)`, root signaling `launchd`, and forged `sigreturn` contexts. `pthread_cancel` is not implemented.

## kqueue, poll and select

- **Preemption quirk:** Non-blocking `poll` returning 0 yields to other threads; other busy-wait syscalls do not.
- **No-op filters:** `EVFILT_FS` never fires (no mounts/unmounts/disk-full).
- **`fileport_makeport`/`fileport_makefd`:** Unmeasured on iOS; refusing semaphores/fsevents is from source (unmeasured); stops on `GUARD_FILEPORT`.
- **`EVFILT_VNODE`:** Generic rename handling is from source (unmeasured); `MAP_SHARED` `msync` detects writes by byte diff (same-value writes do not fire). Stops on watched: dir-over-dir rename, overwrite of hard-linked file, `RENAME_SWAP` beyond same-dir files, other `renamex` flags, linking a symlink, creating through a symlink, `F_PREALLOCATE`, mapping/unlocking watched system files, `pwritev`/`open_extended`/`mknod`/`exchangedata`/`fclonefileat`/`copyfile`/`fsctl`, `NOTE_NONE`, leases, and watching stdio/PTY/FIFO/named shm. Host-side changes and `NOTE_REVOKE` do not fire.
- **Workqueue/libdispatch kqueues:** `EV_DISPATCH|EV_UDATA_SPECIFIC` (`EINPROGRESS` while disabled) works for all user-kqueue filters (measured only on signals/files) but on libdispatch kqueues only for signals and files (ports/timers/procs/pipes vanish immediately); `EV_VANISHED` delete-while-disabled is from source (unmeasured). `KEVENT_FLAG_ERROR_EVENTS` and error-event workq return are from source (unmeasured).
- **User kqueues & `EV_CLEAR`:** Unmeasured descriptor kinds are accepted and never fire (blocking wait stops); `kevent_qos` with non-empty `data_out` on a user kqueue stops. Under `EV_CLEAR`, PTYs fire on own reads/writes, FIFOs follow pipes (unmeasured), socket EOF fires once, and multi-event ordering may differ.

## Sysctls left out

Unmeasured values return `ENOENT`:

- `hw.cpufamily` / `hw.cpusubfamily` for unlisted devices (commpage family = 0).
- Cache sizes (`hw.l1*`/`l2*`) and `hw.perflevel0` details beyond core counts on non-M1–M4 devices.
- `kern.version` / `kern.osrelease` when the kernelcache cannot be read (`osrelease` falls back to build prefix).
- `kern.maxfilesperproc`, `kern.monotonicclock_usecs`, `kern.monotonicclock_rate_usecs`, `hw.cpubrand`, `vfs.generic.maxtypenum`, `vfs.generic.conf`.
- `security.mac.amfi.developer_mode_status` / `_resolved` on iOS (macOS returns 1 on all releases, measured on 27.2 only).
- `kern.bootuuid` / `kern.apfsprebootuuid` on iOS (unmeasured).

Other sysctl / `host_statistics` differences:
- Pre-A14 `chipFeatures` come from LLVM definitions (unmeasured); post-A14 features (`AFP`, `SME`, `SME2`) reflect the host CPU.
- `host_statistics64` supports only the 24/38-word XNU-source sizes (macOS 27.2.1 supports up to 104 words).
- `kern.boottime` starts at epoch 0 of machine uptime; `kern.bootsessionuuid` and entropy are constant across runs.
- Sysctl metadata/flags were measured on macOS 27.2.1; writable sysctls accept and discard new values (`EPERM` on read-only from source, measured on 3 names).

## CPU backends (Hypervisor.framework and KVM)

- **Apple silicon Hypervisor.framework:** Requires `com.apple.security.hypervisor` (`hypervisor.entitlements`).
- **Linux arm64 `/dev/kvm`:** Unmeasured on non-Apple arm64 silicon (Graviton/Ampere/ARMv8.0–8.2 UNDEF fallbacks); Linux `/dev/null` and `/dev/zero` ignore `lseek` and return `EINVAL` for `ftruncate`/`fsync`.
- **AMX coprocessor:** AMX instructions trap out of EL0, so large BLAS workloads run slower than native hardware.

## Out of reach under the current rules

Physical hardware peripherals without a software model (and pre-arm64 releases) stay out of reach:

- **GUI:** AppKit (`WindowServer`) and UIKit (`SpringBoard`/`backboardd`) need display/GPU hardware drivers.
- **Metal & GPU:** `MTLCreateSystemDefaultDevice` returns nil (CoreImage/CoreML fall back to CPU where available).
- **Hardware keychain:** Data-protection keychain on a Mac with a Secure Enclave or an iPhone needs `AppleKeyStore` over the Secure Enclave (`AppleSEPKeyStore`), as do hardware keys everywhere.
- **Sandbox / AMFI / TCC enforcement:** Requires running the real `Sandbox` and `AMFI` kexts from the kernelcache.
- **macOS before 11:** No arm64 code.

## Suspicions not yet tested

- **Remaining kext scope:** Untested `IOSurface` selectors beyond create/lock/share; pre-fileset kernelcaches (iOS 14–15, A8 `AppleTV5,3`); full offline `AppleTV14,1`/visionOS/`Watch7,1` runs; further software kexts (`Sandbox`, `AMFI`).
- **Timer-sensitive commands under host load:** Heavy host load can cause 3 timing-sensitive tests (`ualarm`, CPU limit, 0.3s sleep) to race.
- **`os_log` output:** Goes nowhere without `logd` (or `--env OS_ACTIVITY_DT_MODE=1`); with `logd`, nothing reads its files back.
- **Single-core Unicorn overhead:** On macOS 27.2.1 (M3 Max, 10 MiB SHA-256), Hypervisor runs at 1.00× native (3.41 ms) while Unicorn is 13.0× slower (44.33 ms).
