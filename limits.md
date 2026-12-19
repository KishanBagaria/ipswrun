# Limits

Where guests differ from a Mac or iPhone. Calls that stop the run and name themselves, silent divergences of one code site and assumptions taken from xnu's source without a measurement are in the generated [inventory](limits-inventory.md); see also the [short overview](readme.md#what-does-not-work).

## Ranked limits

| Rank | Gap | Impact | Implementation | Scope |
| --- | --- | --- | --- | --- |
| 1 | [Daemon activation](#daemons-on-demand) | Frameworks silently lose services unless selected with `--on-demand`. Both platforms hit `AppleKeyStore` failures starting `tccd`. | `emulator/launchd.go`, `emulator/build.go` | Per daemon |
| 2 | Signal latency | A thread waiting for CPU time can miss prompt delivery. On one CPU, most signals wait for kernel return, a fault or preemption. This affects sampling profilers. | `emulator/signals.go`, `emulator/cputimers.go` | Scheduler |
| 3 | [Socket domains](#networking) | Missing non-IP protocols, and raw IP beyond the loopback. Unknown domains return `EAFNOSUPPORT`. | `emulator/sockets.go`, `emulator/udp.go`, `emulator/icmp.go` | Air-gapped by default |
| 4 | [Drivers and hardware](#the-io-registry) | Most devices lack NVRAM, HID and `AppleKeyStore`. Display, sensors, MobileGestalt and other kexts remain incomplete. | `emulator/registry.go`, `emulator/iokit.go`, `emulator/kext.go` | Depends on image and hardware |
| 5 | Shared file mappings | Host changes can remain invisible between BSD calls. `msync` always advances mtime after mapped writes. | `emulator/mappedfiles.go` | Timing and concurrent edits |
| 6 | Multiple CPUs | Syscalls, traps and faults share one lock. Guests see one performance level. A send to a kqueue-watched Mach port on one CPU does not make the sender preemptible. | `emulator/multicore_vm.go`, `emulator/vm.go`, `emulator/threads.go` | No multicore Unicorn or P/E topology |
| 7 | Older releases | Pre-26 watches (`Watch1`–`6`), bridgeOS, iOS before 14 and macOS before 11 | `cmd/ipswrun`, `rangefs` | ILP32 ABI, missing SDKs or no arm64 image |
| 8 | Host platforms | Requires Apple silicon macOS or glibc Linux on arm64/amd64. Building guest source requires macOS. | `emulator/artifact.go` | Backend and SDK availability |
| 9 | [Missing sysctls](#sysctls-left-out) | Guests see `ENOENT` for unmeasured hardware or release values. | `emulator/bsd.go` | Per key |

## What to fix first

1. **Everyday tools on macOS 27.2.1.** [3 of 533 commands](tests/commands/known.tsv) differ. [Spotlight](#empirical-surveys) misses TextEdit, `diskutil list` needs `storagekitd` on demand and `--restore-disk` media, `fsck_apfs -l` stops at `fcntl(F_FREEZE_FS)` (the run's volumes cannot be frozen), and `host` needs a name server.
2. **[Release-binary startup](#empirical-surveys).** iOS sandbox registration filters, `com.apple.network.statistics` route-dependent filters and live event reports, and further real kexts (`AppleKeyStore`, `Sandbox`, `AMFI`).

## Silent divergences and deliberate exceptions

### Security, MAC policies and identity

- **Launch constraints.** AMFI's parent constraints are omitted. Launchd reads only code directory hashes in `SpawnConstraint`.
- **Sandbox.** Profiles govern only `bootstrap_check_in` of names no plist has, by programs started outside launchd and by agents. Stacked profiles, unknown filters and unrecognized terminals stop the run. Application lacks full validation. Extensions and Bastion do not enforce access restrictions. Policy call numbers and answers are macOS 27.2.1's on every release (only `set_storage_class`, `bastion` and `protected_volume` are read per release). MAC label errors for FSEvents streams follow xnu's source, unmeasured.
- **Code signing & AMFI.** System binaries report only the common `csops` status bits (`0x26010b01`), without per-binary AMFI bits; `F_CHECK_LV` checks only for a signature header at offset 0; `AMFI 90` answers are macOS 27's on every release. A copied `/bin/ls` runs (macOS policy kills it).
- **Quarantine & provenance.** `com.apple.provenance` is never attached (`Quarantine 87`/`84` omit `0x200`); `responsibility_spawnattrs_setdisclaim` is not wired.
- **Users, groups, audit & personas.** Command-line processes start with only their primary group; `initgroups` does not query a directory service. Set-ID `exec` does not harden task or debugger ports. Audit sessions never expire; session ID wraparound follows xnu's source, unmeasured. Embedded Mach audit tokens report audit UID 0. macOS logged-in persona `1000` (`usermanagerd`) is absent; embedded platforms return a made-up `system` persona (type 4). CLI processes get their own coalition pair rather than a terminal's.
- **Builtin sandbox profiles (`Sandbox 22`).** Read structurally from the kernelcache (unverified on macOS < 27; the first table is assumed when the `autobox` test table is present); failed reads are not cached.

### Files, volumes and the data volume

- **Permissions & ownership.** Only `open`, `access`, directory-write/sticky checks and path traversal enforce guest modes; mutations (`unlink`, `rename`, `mkdir`, `chmod`, …) run as the host user, so a non-root guest can change what a Mac refuses and root is never refused. Changed owners on a kept data volume are keyed by host inode and lost across copies. Privileged VFS policies (long-path attribute buffers among them) and privileged clone ownership follow xnu's source, unmeasured.
- **In-memory-only metadata.** ACLs (not read from the image), unreadable/unsearchable owner directory modes, symlink modes and `/dev/fsevents` multi-link history do not persist across data-volume runs. User `UF_DATAVAULT` denial covers only `lstat`/`stat`/`getattrlist`/`open`/`access`. On Linux hosts, birthtime is mtime.
- **Asynchronous I/O.** The machine-wide request limit is macOS 27.2.1's `kern.aiomax` (1024) on every release. Accounting through `aio_return` follows xnu's source, unmeasured.
- **Host storage, caching and protection.** On Darwin, `F_PREALLOCATE` can reserve host disk space without extending the file. Sync and cache controls on system-volume files, `F_SPECULATIVE_READ`/`F_SINGLE_WRITER` and `HFSIOC_SET_HOTFILE_STATE` do no host storage work. File protection classes are not enforced (no `EBUSY` on unflushed files; without a data volume `/Library` reports class 3, not 0). `clonefile` copies bytes rather than sharing blocks.
- **`/dev` and paths.** `/dev` lists only implemented devices and open PTYs; `/Users` has only the guest home; `/dev/null`/`zero`/`random`/`urandom` report the host's inode numbers, and `/dev` the root volume's device.
- **Directory enumeration.** The iOS `searchfs` refusal and the 128 MiB data cap of both `getdirentries` calls follow xnu's source, unmeasured. Native iOS behavior is unverified.
- **System files.** A system-volume read that fails (bytes the download cache lacks while offline) fails with `EIO`, or the page-in with `SIGBUS` (`EFAULT` for the kernel's access), as xnu's source answers an I/O error; unmeasured. Such a read of the shared cache, of the Data template or in a Mach trap stops the run. System-volume files lack xattrs and reject writes. Cryptex grafts and OTA archives lack installed inode numbers; OTA archives lack hard-link counts. `fsgetpath` and `openbyid_np` miss unseen data-volume files. `/dev/fsevents` is absent on iOS and wakes immediately without coalescing.
- **Mounts.** Guest-initiated mounts, unmounts and authorized updates are unsupported. Filesystem watches miss disk-pressure changes unless a driver signals them. Mount ownership, reload, content protection and iOS restrictions follow xnu's source, unmeasured.
- **Volume metadata.** The installed snapshot's name, UUID and transaction ID are absent. APFS role lookup follows the release kernelcache, unmeasured on hardware. `getfsstat` omits volumes beyond root, devfs, Data and Preboot (absent on macOS 11–12). APFS uses `/dev/disk1` without `--restore-disk`. Older releases reuse macOS 27.2.1 flags. iOS reports one unflagged `Macintosh HD`; what an iPhone's `stat` and `statfs` say of `/private/var` is unmeasured. Separate `--mount` paths report root's `statfs` despite cross-volume `EXDEV` errors.

#### The data volume

- **No `/System/Volumes/Hardware`:** Empty directory (factory activation data is in no image); `mobileactivationd` traps.
- **iOS/tvOS/visionOS/watchOS:** No `firmlinks` or Data template; `/private/var` starts as shipped in the root filesystem without first-boot artifacts.
- **Defaults:** Fixed time zones (macOS `US/Pacific`, iOS UTC). `/private/var/select/sh` is absent (so `/bin/sh` warns and falls back to `bash`).

### Processes, memory, IPC and scheduling

- **Process creation & exit.** The main guest's parent is pid 1 (`launchd`), not a shell (`xpcproxy` exits 66 instead of 78). `fork` eagerly copies touched pages instead of copy-on-write. An exited process keeps its memory until the run ends on the Unicorn engine, and the run's own program on every engine. PIDs are never reused in a run. Malformed Mach-O binaries fault instead of returning `EBADEXEC`/`SIGKILL`. `POSIX_SPAWN_SETEXEC` skips orphaned-pgrp checks, and `waitid` reports `CLD_KILLED` for `CLD_DUMPED`. Resetting distinct real and effective IDs at spawn follows xnu's source, unmeasured.
- **Kernel memory reports.** `zprint` and `meminfo` omit dynamic zones and some kernel-only ports. Allocation reporting covers only page tables, managed memory and wired memory; the wired total includes the fixed guest baseline. Privileged queries need allocator history the guest lacks. The iOS entitlement check and omission of kext headers follow xnu's source, unmeasured on an iPhone.
- **Process lists.** `kern.proc` and `proc_listpids` omit `kernel_task` and unstarted daemons. Priorities, sizes and terminals are zeroed. PIDs appear in birth order. `kern.procargs2` omits some launchd keys. `PROC_PIDLISTFDS` includes dyld cache descriptors. PID versions are machine-local and `rec_execcnt` uses the audit token version.
- **Resource usage.** `host_info` fixes RAM at 8 GiB and `host_processor_info` returns zero ticks. `getrusage` and `proc_pid_rusage` count fetches in 16-page units, exclude host downloads and report zero signals and involuntary context switches.
- **Task access.** Privileged processor set rights and task enumeration omit MAC filtering. Split IDs, PID 0 resource limits, privileged memory priorities, task policy and iOS roles, suppression, wakeups, idle sleep and zone queries follow xnu's source, unmeasured.
- **Ports, exceptions & semaphores.** Snapshots predating queued audit tokens cannot recover a sender's former credentials. The bootstrap port is a raw number; read task ports do not reject task-only `mach_port_*` mutations; blocked Mach sends lack priority inheritance. Non-fault exception ports (`RESOURCE`, `GUARD`, `CORPSE_NOTIFY`) are never raised; `thread_info` gives a made-up default priority of 31, 0 CPU share, and running for threads that have not run yet; `task_restartable_ranges_synchronize` never triggers; semaphores are not real Mach ports. The kernel queue ceiling follows xnu's source, unmeasured.
- **Scheduling.** Nice values and QoS overrides do not affect CPU time. Eventlink wakeups use the ordinary run queue. Workqueue unbinding, cooperative QoS and direct handoff on blocking signal-and-wait follow xnu's source, unmeasured.
- **Throttling.** Priority and task policy settings, coalition background holds, `process_policy` CPU limits, `proc_rlimit_control` kind 3, `memorystatus_control`, `proc_track_dirty` and VM reclaim rings do not throttle, purge or trigger jetsam.
- **Resource limits.** The initial dyld mapping bypasses `RLIMIT_NOFILE`. Unrecognized ledger layouts truncate reporting after `wired_mem`. `objc_bp_assist_cfg_np` returns `ENOTSUP`. IOKit charges, privileged transfers, wire and file ceilings, write permissions and iOS freezer and process limits follow xnu's source, unmeasured.
- **Memory layout & sharing.** Guest VA space is 44-bit (macOS ≤ 15 `malloc` nano-zone warns without `MallocNanoZone=0`). Out-of-line memory sent in a Mach message arrives as a copy; shared-cache or already partially shared memory cannot be shared via `mach_make_memory_entry`/`mach_vm_remap`. `mach_vm_region` lacks extended information and external pager counts, never coalesces adjacent mappings, reports shared-cache code as `r-x` (a Mac says `r--`), and keeps dyld separate. `mach_vm_remap` of a file copies instead of sharing; `mach_vm_reallocate` stays in place whenever room exists.
- **Signals, timers & cancellation.** Threads blocked in `pthread_mutex_lock`, `mach_msg` or workqueue park are not interrupted by signals. Fault contexts omit `esr`, omit chip bit `0x1000` in `ucontext`, and assume no PAC pointers; unknown instructions stop instead of raising `SIGILL` (except AMX state faults). CPU timers (`ITIMER_VIRTUAL`/`ITIMER_PROF`/`RLIMIT_CPU`) cannot split user from kernel time, target the process rather than the burning thread, and linger in timer-stepping mode for 0.1 s after cancellation. Under `--fast-clock`, warping idle timers moves the guest's wall clock ahead of the host's (TLS validity checks under `--network` see it).
- **kqueue, `poll`, `select` & workloops.** Non-blocking `poll` returning 0 yields to other threads; other busy-wait syscalls do not. `EVFILT_VNODE` misses host-side changes and `NOTE_REVOKE`. On libdispatch kqueues, a disabled `EV_DISPATCH|EV_UDATA_SPECIFIC` read, write or socket watch of a descriptor is removed at once, and removing one that is not there is `ENOENT` only with `EV_RECEIPT`, where xnu's source answers `EINPROGRESS` and keeps the first, and `ENOENT` always (unmeasured of descriptors). On user kqueues, unmeasured descriptor kinds are accepted and never fire; under `EV_CLEAR`, PTYs fire on own reads/writes, socket EOF fires once, and multi-event ordering may differ. Workloop ownership does not reject stale wait/wake flag mismatches. The root exception to `poll`'s descriptor limit follows xnu's source, unmeasured.
- **Pipes and sockets.** Pipe inodes are made up and buffers never shrink under pressure. Host-backed sockets and protocols beyond Unix sockets, TCP and UDP lack `O_ASYNC`. Uncached FIFO hard links require writable mounts on the same volume.
- **IPC.** SysV IPC uses fixed boot limits, wakes waiters FIFO and zeroes kernel-pointer padding in `IPC_STAT`. POSIX checks for other users and root follow xnu's source, unmeasured.
- **Terminals and hooks.** PTYs report zero times, never wake `select(/dev/tty)` and lose undrained output on exit. Signal interruption while opening a replica is unmeasured. `--hook` matches executable basenames, rejects duplicate library basenames and uses `DYLD_INSERT_LIBRARIES`, which setuid binaries ignore.

### Daemons on demand

- **Selection.** Most jobs need `--on-demand`. Jobs with missing executables or users absent from `passwd` are skipped. launchd does not read `dslocal`. Plist log paths are ignored and job output requires `--trace`.
- **Triggers.** Calendar jobs miss later time zone changes. Path rules ignore relative paths and expand `~` only for user agents. `WatchPaths` lacks batching and replay. Registry, event and socket triggers require named daemons or macOS Aqua agents. Internet listeners support only TCP or UDP on loopback or wildcard addresses.
- **Restarts.** Exit triggers cover daemons and macOS Aqua and Background agents. Message triggers skip special ports, exception servers and unknown service options. On iOS, launch timing, queue limits, non-launching check-ins, port resets and exec handling are a Mac's.
- **Domains.** Only the logged-in user has an agent namespace. Direct `--root` launches use the system domain, unlike a native login with `sudo`. Services supplied by `--agent` or `--daemon` appear in every domain and lack `XPC_SERVICE_NAME` and `XPC_FLAGS`. Root and entitled lookups are unmeasured. LoginWindow-only path jobs run as root in the system domain, from Apple's documentation.
- **XPC bundles.** Discovery requires a `SystemLibraryTreeState` entry and an `XPCService` dictionary. Custom accounts and apps' own bundles are unsupported. Only `Application` services handle `JoinExistingSession`, `_MultipleInstances`, sandbox profiles and some RunningBoard options. A child of `fork` loses the parent's registered images. On macOS 11 the service waits in AppKit without checking in. The default iOS service type is a Mac's.
- **Wildcard startup (`--on-demand '*'`).** On macOS 27.2.1 the Foundation guest hits an AMFI panic about missing chip identity or, with `--identity`, `AppleKeyStore` waiting for the Secure Enclave. `cryptexd` stops at `FSIOC_GET_GRAFT_INFO` (installed graft files and inode allocations are missing) and `mount_apfs` needs updates to root, Preboot and Data. On iOS, `IOMFB_bics_daemon` faults in CoreFoundation.
- **Legacy launchd jobs.** Job control excludes iOS, monitored jobs and plist jobs. `SubmitJob` requires an absolute executable path. System jobs support only immediate `OnDemand=false` submission, without timer or environment overrides and removal. System behavior, shutdown ordering and privileged queries are unmeasured.
- **Launchd requests.** Event delivery requires a publisher and excludes `DomainInternal` and `RequireTrusted` streams. `AppleQEMUGuestAgent` exits 1 after I/O Registry stream check-in. Job attributes (`712`) use alphabetical service order. Job manager requests `1001`, `1004` and `1008` lack dynamic submission. Request `301` omits some XPC and extension values. Request `905` lacks monitor registration. Ambiguous jetsam files block startup. On iOS 15 a job lookup stops: `launchd.plist` has `cryptexd` under `#IfVariant AllowsSecurityResearch`, unmeasured.
- **Socket activation.** Check-in lacks Bonjour. `SecureSocketWithKey` requires an Aqua agent and a unique key. Other socket types and iOS use a Mac's UDP restart timing and receive thresholds. Multicast reactivation and Unix datagram timing for installed agents are unmeasured.
- **Containers and helpers.** `secinitd`, `trustd`, `opendirectoryd` and `authd` start by themselves only on a virtual Mac with `--identity`; elsewhere `secinitd` needs explicit activation alongside `containermanagerd*` and `trustd*`, and `id` finds no groups. With `authd`, macOS 11's `configd` needs the application firewall's kernel extension, which is not loaded. Storage classes receive dynamic numbers starting at `04`, even where SIP clears them. `opendirectoryd` receives no kernel identity lookups. `authd` has no EndpointSecurity clients. The detached session's background exception port receives nothing.
- **Network policy.** NECP stores policies without enforcing them. Statistics lack delegated PID and UUID filters. Skywalk lacks channel creation, provider metadata and privileged cross-controller visibility.
- **Known daemon failures.** `AppleCredentialManagerDaemon` hits a null kext access at startup on both 27.2.1 images (macOS `AppleCredentialManagerUserClient::start`). `SecKeyCreateRandomKey` requires `kSecUseDataProtectionKeychain` (non-permanent): macOS's default is legacy CDSA behind `securityd`. `audiomxd`, `cloudd` and `coreauthd` keep retrying services that are not started (`com.apple.BluetoothServices`, refused 1102; `nsurlsessiond`). `scsid` as non-root waits forever; `watchdogd` traps without `IOWatchdog`; `kernelmanagerd` traps on `/var/db/KernelExtensionManagement/Staging` as non-root.

### The I/O Registry

Only the restore image's device tree (`IODeviceTree`), `IOPMrootDomain` (macOS), `IOResources` and lazily loaded real kexts are present.

- **Omitted properties.** Boot-loader placeholders and all-zero properties in the image are omitted, so properties that are zero on a real device too (`has-exclaves`) are missing, and `pmap-io-ranges` is shorter than a live one. macOS keeps `/chosen/osenvironment`; `/chosen/chip-id` and `board-id` come from `BuildManifest`; `unique-chip-id` and `/chosen`'s `mac-address-*` are made up with `--identity` (an iPhone's addresses in a Mac's form, unmeasured).
- **Missing entries.** No serial number, `boot-uuid` or macOS platform UUID without `--identity` (`gethostuuid` then answers one fixed UUID, where the kernel would wait for the property); empty `/options` (NVRAM) outside `VirtualMac2,1`; no boot-loader `/chosen` children; no `IOKitDiagnostics` (so `ioalloccount` and `ioclasscount` exit 71) or `OSPrelinkKextCount`; entry order follows the raw device tree, not live order. `IOPower:/` (`IORootParent`) answers only the 5 encoded identity properties, on macOS with `--identity`. `IOPMrootDomain` never changes state.
- **Driver catalogue.** Boot monitors and runtime DriverKit instances are absent: no DriverKit program runs, so a dext the kernel matches (`IOUserDockChannelSerial`, launched through `kernelmanagerd`) stops the run and holds the platform expert busy until the kernel gives up on it. iOS metadata and inactive DriverKit entries follow xnu's source, unmeasured. `IONetworkStack` faults on a null read on iOS 27.2.1. Device-tree nodes are generic `IOService` instances with incomplete retain counts.
- **`IOResources`.** Only `IOKit` and `IOBSD` count as published at boot. A resource named only by a waiting personality is assumed to be published by a program (from the files of `scsid` on macOS 27.2.1, not a boot). Drivers start on first lookup, lack a plane location and require the exact class or the iOS `IOCoreSurfaceRoot` alias. Stripped iOS `FairPlayIOKit` → `fairplayd` RPC is unverified.
- **The kernel's own IOKit boot (platform expert, root power domain, NVRAM).** Only on `VirtualMac2,1`, and with `--identity` on other Macs from macOS 15.6. Not on iPhones: their kernels have no names, and the functions IOKit boots by are not found. On Macs other than `VirtualMac2,1` no driver of the device's own hardware starts, and the NVRAM is empty at each start.
  - The virtual Mac runs macOS 15.6.1, 26.0, 26.6.2, 27.0 and 27.2.1, only with `--identity` (without `unique-chip-id` AMFI panics). macOS 11 has no `VirtualMac2,1`. macOS 12.0.1 and 12.6 need the kernel's zone startup, which is not run. On macOS 15.0 AMFI makes entitlements only of a signature it has validated (`OSEntitlements::withValidationResult`), and the run stops at the first entitled process (`powerd`). macOS 13 and 14 are untested.
  - The virtual platform's config register 1 (strong identity) answers `ENOENT`: the real value is an Apple-certified host key given only to Apple's Virtualization service, so `AppleVirtualPlatformIdentityService` does not start and nothing vouches for the device (IDS registration for iMessage).
  - Raw reads of a kernel thread's process and credential fields see zeros.
  - `AppleKeyStore` runs over the xART on the auxiliary storage. A new data volume's effaceable storage is formatted as a restore does and the keystore makes the machine's keys by its own reset; that a restore does so is from the keystore's code and was not watched. The restore's AP ticket (`aptk`) and the system keybag an install leaves in the xART are absent.
  - Only `VirtualMac2,1` has a disk slot. The guest's volumes are not mounted through the storage drivers: kexts and device-node users see the disk (`--disk` or `--restore-disk`), the guest's files come from the host. `--restore-disk` adds empty Preboot and Data volumes to the container, only with `--identity`; a Mac's Recovery, Update and VM volumes are absent (Data is `disk1s3`). Writes to the restore disk are kept in the data directory's `disk-writes` (in memory without `--data`); it offers neither discard nor write-zeroes, where a Mac's virtual disk says it has `Unmap`. What the kernel's file and buffer calls answer is from xnu's source, unmeasured.
  - Without a [desktop session](#desktop-and-apps), login uses the release's `security` command with an empty password. Only `loginwindow` performs `AKSIdentityLogin` and starts the full session.
  - Secondary CPUs are not booted. Of platform devices only the AES engine (without hardware descrambler function 1), the GIC (interrupts go only to processor 0, between kext calls and waits) and the PCIe host with the auxiliary storage (MSI-X only, no INTx) are modelled.
- **Notifications.** `io_service_add_notification_bin_64` misses later kext events without a booted IOKit service plane and exported matching notifier. Termination does not defer destruction of the service port. `io_service_add_interest_notification_64` delivers events only from kext-run services (missing `IOPMrootDomain`'s initial message).
- **Real kext execution (`IOSurface`, `IOCryptoAcceleratorFamily`, `FairPlayIOKit`).**
  - Only `MH_FILESET` kernelcaches (macOS 11+, iOS 16+). Pre-fileset iOS 14–15 and further kexts (`Sandbox`; `AMFI` beyond credential entitlements; `AppleKeyStore` outside `VirtualMac2,1`) are unsupported. Outside `VirtualMac2,1` there is no Secure Enclave, whose firmware is encrypted: `AppleKeyStore` opens on a Mac with `--identity` and stops at the first call that needs it; on iOS it stops before, in `secureRoot`, which asks a platform expert (as does macOS 11.0.1's, when `opendirectoryd` opens `odgroups`). On iOS 18.0 and 26.0 `AppleMobileFileIntegrity` panics as its MAC policy starts.
  - On stripped kernelcaches where `lck_mtx_sleep`/`assert_wait` are not found, kext-started threads do not run; unfound thread-call/event-source hooks are accepted and never run; the kext's own `OSKext` handle returns 0 for every method; unpatched kernel functions run against an absent kernel. Of the kernel's locks only an `IORecursiveLock` (a work loop's gate) is waited for when another thread holds it; an `IOLock`, `lck_mtx` or spin lock is taken at once, as no two kext threads run concurrently.
  - macOS 12.0.1 is untested; on 12.6 a missing `ExtensionFoundation` range blocks the offline `iosurface` run. Stripped iOS kernels are tested only on 18.0, 18.7.12 and 27.2.1.
  - **Deliberate exception (`IOAESAccelerator`).** Hardware UID key slots (`0x899`–`0x89c`) are silicon fuses, so `performAES` derives a deterministic per-machine key from `hostUUID` (using `IOAESKeyData` offsets `+32`/`+36` from `IOCryptoAcceleratorFamily` disassembly).

### Networking

#### Loopback, local sockets and control protocols

- **Local sockets & `SCM_RIGHTS`.** Closed cycles of descriptors sent via `SCM_RIGHTS` leak. Unknown mbuf sizes block allocation-dependent datagram limits and queued stream statistics. Older snapshots lack stream allocation history until queued data drains. Queued kernel event wait flags follow xnu's source, unmeasured.
- **Loopback TCP & UDP.** TCP uses fixed buffer sizes (`146988`/`408300`, no autotuning), sequential ephemeral ports from `49152`, immediate resets except while awaiting a zero-window probe, non-blocking `ECONNREFUSED`, no-op keepalive options, and macOS 27.2.1 `TCP_INFO`/`TCP_CONNECTION_INFO` sizes on every release. `TCP_INFO` of a connection under way stops the run, and Network.framework asks it of every connection, so `NSURLSession` to `127.0.0.1` needs `--missing`. UDP loopback delivery is synchronous, `ECONNREFUSED` fires more consistently than on a Mac, and multicast goes over loopback only when explicitly set. Implicit privileged TCP port allocation, socket privilege inheritance from root listeners, root socket creation flags and workqueue socket filter attachment follow xnu's source, unmeasured.
- **ICMP and raw IP.** What only root sees follows xnu's source, unmeasured: raw sockets' options and sends (`IP_HDRINCL`, `IPV6_CHECKSUM`), the kernel's answer to an echo request (ttl and hop limit 64), timestamp and ICMPv6 echo requests handed to raw sockets, and a socket's own IPsec policies; so do queued ICMP byte counts. Without `--network` raw packets to other hosts fail with `ENETUNREACH` or `EHOSTUNREACH`.
- **Routing.** Without a network card, `SYSPROTO_EVENT` reports only loopback `SIOCAIFADDR`, `PF_ROUTE` updates cover only loopback addresses and `configd`'s loopback and multicast routes (`224.0.0.0/24`), and under `--network` routing table reads return `ENOENT` (the host's routes are not modelled).
- **Control sockets.** `SYSPROTO_CONTROL` covers only `com.apple.netsrc`, `com.apple.network.statistics` and `com.apple.net.netagent`. NECP ignores stored agents. Bind-only options, NECP routing, entitlement checks, agent triggers and interface guidelines follow xnu's source, unmeasured.
- **A virtual Mac's network card.** Only `VirtualMac2,1` with `--network` has one (`en0`, under Apple's `AppleVirtIONetwork`). Compared with the VM:
  - `ifconfig en0` has no `options`, `media` or `status` lines: the kext sets no capabilities and answers `SIOCGIFMEDIA` with `EOPNOTSUPP`, where the VM's `en0` is a native Skywalk interface.
  - The machine's own IP layer sends by the card only UDP to groups (multicast DNS's): its other sockets go out by the host's. It takes from the card only ARP replies and IPv4 UDP to its address or to all. bpf devices and `PF_NDRV` sockets bind only to the card's interface; `PF_NDRV` takes only an ether type (no 802.2 SAP or SNAP).
  - Names are answered by the release's `mDNSResponder` only with `--identity` (otherwise by `emulator/dns.go`).
  - Under heavy host load (load average near 20), `scutil --dns` can show one empty resolver and `scutil --nwi` no interface for the whole run, though `configd`'s store has the service; cause not found.
- **No-network defaults.** Without `--network`, only `lo0` exists (`127.0.0.1`, `::1`, `fe80::1`). `NET_RT_IFLIST*` reports zero packet/byte counters, omits mDNS multicast groups and, even under `--network`, the host's external interface. `SIOCSDEFIFACE_IN6` creates no route.

#### TCP beyond the machine

With `--network` (tested manually, not in `tests/matrix.sh`):

- **Buffering & timing.** Guest TCP buffers stack on top of host buffers; resets while not reading surface on the next syscall rather than `poll`/`kevent` (dropping unread host bytes); closing a socket with pending host writes delays the reset; run shutdown waits up to 5 s to drain host writes; `com.apple.netsrc` counts only loopback connections; UDP `SIOCGCONNINFO` omits pending errors. Established TCP, multicast, external and unfiltered final statistics reports stop the run. Polls do not yield early on kernel lock contention. Older snapshots can lack the last socket owner or executable UUID. Network statistics watches, last-owner filters, count page sizes and traffic counts follow xnu's source without live host subscriptions.
- **External interface, DNS & ICMP.** On macOS hosts, the external interface is the host's (a `VirtualMac2,1`'s is its network card, above), without MAC address or signatures; `SIOCGIFCONF` lists `lo0` only; interface marks are guest-only. On Linux hosts there is no external interface. DNS is served by ipswrun, not the release's `mDNSResponder` (but on a virtual Mac with the card and `--identity`): macOS hosts omit interface, cache and negative-TTL metadata; Linux hosts use the host resolver with a 60 s TTL and answer only `A`/`AAAA`. ipswrun's stand-in answers a browse with `kDNSServiceErr_Unsupported` (`ippfind` exits 2 where a Mac's exits 1). On Linux hosts, outbound ICMPv4 makes up the stripped 20-byte IPv4 header with TTL 64 and requires host `ping_group_range` permission; real IPv6 external connections are unit-tested only, and outbound TCP is untested (socket buffer sizes report doubled).

## Sysctls left out

Unmeasured values return `ENOENT` (implemented keys are counted in [limits-inventory.md](limits-inventory.md#summary)):

- `hw.cpufamily` / `hw.cpusubfamily` for unlisted devices (commpage family = 0).
- Cache sizes (`hw.l1*`/`l2*`) and `hw.perflevel0` details beyond core counts on non-M1–M4 devices.
- `kern.version` / `kern.osrelease` when the kernelcache cannot be read (`osrelease` falls back to build prefix).
- On iOS, `kern.monotonicclock`, `kern.monotonicclock_usecs`, `vfs.generic.maxtypenum`, `vfs.generic.conf`, `vfs.generic.vfsidlist`, `security.mac.amfi.developer_mode_status` / `_resolved`, `kern.bootuuid` and `kern.apfsprebootuuid`.

Other sysctl differences:
- The [macOS filesystem table](tests/survey/vfstable.c) uses fixed registrations from 27.2 and 27.2.1. `security.mac.amfi.developer_mode_status` is 1 on every macOS release (measured on 27.2 only).
- No bridge clock supplies timestamps. The zero conversion rate on iOS follows xnu's source, unmeasured on hardware.
- Pre-A14 `chipFeatures` come from LLVM definitions; post-A14 features (`AFP`, `SME`, `SME2`) reflect the host CPU; DIT, SHA-3 and SHA-512 instructions are reported absent (`0`).
- `kern.boottime` starts at epoch 0 of machine uptime.
- Privileged sysctl writes other than `kern.hostname` are unimplemented. Hostname writes and embedded name visibility follow xnu's source, unmeasured as root or on iOS. Permission checks on iOS use metadata measured on macOS 27.2.1.

## Empirical surveys

[Binary surveys](tests/survey/run.sh) run each Mach-O in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin` and `/usr/libexec` without arguments under `--missing`, and [compare](tests/survey/score.py) them with a [macOS VM](tests/survey/native.pl). Mach routine names follow xnu's `.defs`, unverified live. What differs:

- **macOS 27.2.1 binaries** (`VirtualMac2,1` with `--identity` and `--network`). Most differences are [launch constraints](#security-mac-policies-and-identity). Others:
  - `fsck` exits 8 where a Mac exits 65: without `--restore-disk` the device `statfs` names for the root volume (`/dev/disk1`) is not in `/dev`.
  - `IOAccelMemory` exits 1: nothing starts `AppleParavirtGPU`, which a Mac starts at boot, so no `IOAccelerator` is found.
  - `DevToolsSecurity` exits 152 where a Mac over ssh exits 153: the run's program is in a login session with graphic and console access (flags `0x6030`, a Terminal's) though nobody has logged in, so `authd` looks for `com.apple.security.agent` in user 501's domain.
  - `scselect` finds no network sets: `configd` is not running unless started.
  - `networkQuality` measures and exits 0 where the VM's exits 1.
  - Missing calls in programs that end alike: `Sandbox 89` and `31` in `sandboxd`, `EndpointSecurity 24` in `su`.
- **macOS launch daemons** (27.2.1, `VirtualMac2,1` with `--identity`, root), compared with `launchctl print` on a VM:
  - `xprotectd`'s EndpointSecurity `newUserClient` asks for `kernproc`'s credential through `p_proc_ro`, which the host's processes do not have (`zone_require_ro failed`).
  - Exit 1 where a Mac runs them, causes not found: `AirPlayXPCHelper` (`com.apple.airplay.agent.services`, an agent's, is refused), `bluetoothd`, `Kerberos.kdc`, `lockd`; `systemstats.analysis` exits 255 and `familycontrols` 0.
  - `WindowServer`, started alone by a message to `com.apple.iohideventsystem` with no `loginwindow`, exits 0 from its main queue 13–20 seconds after it starts; cause not found.
  - Launchd requests missing: `smb.preferences` (801), `deviceconfigurationd` (805 and a non-launching check-in), `kcgend` (821, then `reboot2`).
  - Other single failures: `UserEventAgent` aborts as launchd refuses an event stream (`ESRCH`); `logind` releases a suspended XPC connection; `gssd` locks an `os_once_t` within itself; `mobileactivationd` cannot make its directories; `cryptexd` (`FSIOC_GET_GRAFT_INFO`); `sandboxd` (Sandbox 89/31); `nfsd` (`nfssvc`); `racoon` (`PF_KEY`); `nfcd` (`RootDomainUserClient` method); `PerfPowerServices` (wake properties of the power root); `vsdbutil` (`mount_apfs` updates); `triald.system` (`mincore` of reusable pages); `bootpd` (a UDP option); `softwareupdated` (`fsctl` `0x20006832`). `eoshostd`, `xartstorageremoted` and `sntpd` fail run directly.
- **iOS 27.2.1** (`iPhone15,2`, not compared with an iPhone):
  - Most traps, and 222 launch daemons, are one null read in `AppleKeyStore` as a client opens it, in `secureRoot` ([real kext execution](#the-io-registry)), many through `containermanagerd`; `nsurlsessiond` and `FileProvider` among them. `lockdownd` cannot make `/private/var/root/Library/Lockdown` as `mobile`, `watchdogd` finds no watchdog driver, and `fskitd` panics in `lifs` at `vfs_fsadd`.
  - Aborts: `fusiond` and `latticed` link frameworks in neither the dyld cache nor the file system (`FusionPluginKit`, `SystemServiceMonitor`); `cryptexd` gets `EACCES` from `mkdirat` as `mobile`; `usermanagerd` fails to load its persona manifest; `launchd_cache_loader` finds a cdhash not in the trust cache.
  - Waits in NanoRegistry once `com.apple.nano.nanoregistry.paireddeviceregistry`, not started on demand, is not found.
  - Missing calls: launchd memory counters for `ltop`, the entitlement filter for `nlcd`'s `mach-register` rule, `applekeystored`'s interest notification on `AppleKeyStore`, and launchd job attributes for `ThreadCommissionerService` and `threadradiod` (`712`) and `runningboardd` (`719`).
  - On a fresh volume `fileindexerd` waits for Setup Assistant after first-unlock and setup notifications arrive. Keybag unlock and indexing are unverified.
  - **MobileGestalt:** `com.apple.MobileGestalt.plist` keys (`MarketingName`, screen dimensions, `DeviceSupportsFaceID`) and boot-loader IDs (`ChipID`, `BoardId`, `DieId`, `UniqueDeviceID`) return null or fallbacks.
  - **Keychain:** Entitled `SecItemAdd` fails with `errSecNotAvailable` (`-25291`) without `AppleKeyStore`, which runs only on `VirtualMac2,1`.
- **Spotlight (macOS 27.2.1).** `mds` cannot find `com.apple.metadata.mdbulkimport` in `_spotlight`'s bootstrap. On `Macmini9,1`, Disk Arbitration finds no media for root, Data or Preboot. With FSKit and CoreServices active, `mdutil -s /` reports an unknown indexing state and `mdfind` misses TextEdit (a Mac with its volumes indexed finds it by bundle identifier, not by `mdfind -name`).

## Platforms, backends and image formats

- **Exclaves.** The response to `exclaves_ctl_trap` on `VirtualMac2,1` follows the macOS 27.2.1 kernelcache and xnu's source, unmeasured. Chips that may have exclaves stop: a Mac with an M4 or M5 stops in `logd` as soon as something starts it.
- **Apple silicon Hypervisor.framework:** Requires `com.apple.security.hypervisor` (`hypervisor.entitlements`).
- **Linux arm64 `/dev/kvm`:** Unmeasured on non-Apple arm64 silicon (Graviton/Ampere/ARMv8.0–8.2 UNDEF fallbacks); Linux `/dev/null` and `/dev/zero` ignore `lseek` and return `EINVAL` for `ftruncate`/`fsync`.
- **AMX coprocessor:** On Apple silicon macOS with a known M1–M4 host `hw.cpufamily`, compatible ops run on host AMX; unknown chips and Linux hosts use Go emulation. Non-M4 guests use M3 AMX semantics (a superset of M1/M2).
- **Unicorn** is about 13× slower than Hypervisor.framework, which runs at native speed.
- **Compressed image members & formats (`rangefs`, `dyldcache`):** Disk images in deflate-compressed ZIP members (macOS 13–14, iOS/tvOS 16–17, OTAs) cannot be read by HTTP range and require `--stream-compressed`. iOS 12–13 root directories cannot be read by range. `dyldcache` supports slide info v2, v3 and v5 only.
- **Host terminal & output:** Only single-release interactive runs on a host TTY attach `/dev/ttys000`. Multi-release runs and auxiliary guests cap captured stdout/stderr at 64 MB.
- **Older snapshots:** Without a saved bootstrap domain, a changed UID or missing job plist can put a restored process in the wrong domain. Restore rejects queued UDP datagrams without receive metadata and pending nonempty polls without saved descriptor arrays. Detached FIFOs keep only their mode. Missing event sizes prevent delivery to blocked `kevent` callers. UDP generation numbers, socket privilege flags and pending selection state may be absent.
- **Snapshots across backends:** live CoreFoundation/Foundation objects signed with `pacga` fail authentication (`brk #0xc470`) when restored on another `--backend`: Unicorn computes `pacga` in software, Hypervisor with the hardware key. Use matching backends.
- **Snapshot storage.** Restoring `VirtualMac2,1` discards later NVRAM and xART writes even with `--data`.
- **Snapshot identity.** A snapshot saved without `--identity` cannot be restored with one once its machine has made the device tree.
- **Snapshot connections.** Restoring a host-backed TCP connection returns `ECONNRESET`.

## Desktop and apps

iOS lacks the display and GPU drivers needed by SpringBoard and backboardd. macOS desktop testing covers only `VirtualMac2,1` on 27.2.1.

- **Host requirements.** WindowServer requires an Apple silicon Mac running macOS 15.2 or later and `--missing`. Access to graphics devices prevents snapshots.
- **Login.** The login needs individually selected jobs ([`tests/gui/desktop.services`](tests/gui/desktop.services)) and Setup Assistant marked done; without `/var/db/.AppleSetupDone`, Setup Assistant is requested and does not start. Wildcard activation stops in a driver. Without `--restore-disk --identity`, `opendirectoryd` crashes looking up the data volume's `IOMedia`. There is no `/dev/console`.
- **Reliability.** At four CPUs the desktop appeared in 28 of 32 logins. Each failure had a menu bar without status items: libdispatch's drainer takes away a waiting thread's workloop registration before the thread makes it, which ipswrun accepts and macOS refuses with `ENOENT` (measured, macOS 27.3), and `runningboardd`'s main queue then waits for ever. Refusing it is not made: with it, three of twenty logins stopped before the login window at a kernel extension's fault in `IORegistryEntry::copyProperty`, unexplained. A four-CPU login takes 32–50 seconds from the password to the Dock against 28–29 on one, and menus 0.4–1.0 seconds against 0.1–0.2: the machine's one lock is held about 85% of the time. `--window` requires one CPU.
- **Display and input.** One 1920×1080 display, no guest pointer, and at most about 20 frames per second with `--live`. Keyboard and trackpad need `com.apple.Virtualization.AppleVirtualPlatformHIDBridge` on demand. Scrolling, gestures and host-reserved shortcuts are unavailable.
- **Finder and wallpaper.** Renaming the desktop disk gives error −36. Wallpaper needs `--disk` with an APFS Data volume. Enabling the widgets daemon starts about 40 extensions, many of which trap, and `WallpaperAgent` times out.
- **App lifecycle.** Apps start before their manager releases them. Services miss the connection's `xpc_connection_set_bootstrap` data. Duplicate extension launches stop the run. Replies to `loginwindow` and `runningboardd` come from client code and Mac logs, unmeasured. `launchservicesd`'s request for an ended app's coalition's jobs (launchd routine 1016) takes an entitlement no probe has; under `--missing` it fails, and `launchservicesd` has no launchd connection for the rest of the run.

| App | Observed failure or required service |
| --- | --- |
| Phone, FaceTime | No window within 50 seconds or an error. Phone traps in CallsAppServices. |
| Music, TV | On direct launch, `fairplayd` replies −304 to request 1203. Both apps abort after failed `com.apple.windowserver.active` lookups. |
| Mail | Requires `com.apple.accountsd.accountmanager`. |
| Books | Requires `com.apple.ibooks.BLService` and `com.apple.BKAgentService`. |
| Maps, Weather, Messages | Require `com.apple.frontboard.systemappservices`. |
| Preview, Safari, App Store | Missing `com.apple.ContainerMigrationService`, missing cryptex app, and connection failure respectively. |
| ScreenSaverEngine | Stops in `libsystem_secinit`. |
| System Settings | The search finds no pane (Appearance, Displays, About). |

## Out of reach under the current rules

- **Metal & GPU:** `MTLCreateSystemDefaultDevice` returns nil (CoreImage/CoreML fall back to CPU where available).
- **Hardware keychain:** Data-protection keychain on a Mac with a Secure Enclave or an iPhone needs `AppleKeyStore` over the Secure Enclave (`AppleSEPKeyStore`), as do hardware keys everywhere.
- **Sandbox / AMFI / TCC enforcement:** Requires running the real `Sandbox` and `AMFI` kexts from the kernelcache.
- **macOS before 11:** No arm64 code.

## Verification gaps

- **Remaining kext scope:** Untested `IOSurface` selectors beyond create/lock/share; pre-fileset kernelcaches (iOS 14–15, A8 `AppleTV5,3`); full offline `AppleTV14,1`/visionOS/`Watch7,1` runs.
- **Timer-sensitive tests under host load:** `ualarm`, CPU limit and 0.3 s sleep tests can race.
- **`os_log` output:** Without a data volume, system logging requires an explicit provider. On macOS 27.2.1, `log show` warns of partial or missing metadata. The iOS 27.2.1 image lacks `/usr/bin/log`.
