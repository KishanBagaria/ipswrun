# Limits

Where guests differ from a Mac or iPhone. Calls that stop the run and name themselves, silent divergences of one code site and assumptions taken from xnu's source without a measurement are in the generated [inventory](limits-inventory.md); see also the [short overview](readme.md#what-does-not-work). *Source-only* below means from xnu's source and not measured.

## Ranked limits

| Rank | Gap | Impact | Scope |
| --- | --- | --- | --- |
| 1 | [Daemon activation](#daemons-on-demand) | Frameworks silently lose services unless selected with `--on-demand`. Both platforms hit `AppleKeyStore` failures starting `tccd`. | Per daemon |
| 2 | Signal latency | A thread waiting for CPU time can miss prompt delivery. On one CPU, most signals wait for kernel return, a fault or preemption. Sampling profilers suffer. | Scheduler |
| 3 | [Socket domains](#networking) | Missing non-IP protocols, and raw IP beyond the loopback. Unknown domains return `EAFNOSUPPORT`. | Air-gapped by default |
| 4 | [Drivers and hardware](#the-io-registry) | Most devices lack NVRAM, HID and `AppleKeyStore`. Display, sensors, MobileGestalt and other kexts remain incomplete. | Depends on image and hardware |
| 5 | Shared file mappings | Host changes can remain invisible between BSD calls. `msync` always advances mtime after mapped writes. | Timing and concurrent edits |
| 6 | Multiple CPUs | Syscalls, traps and faults share one lock. Guests see one performance level. A send to a kqueue-watched Mach port on one CPU does not make the sender preemptible. | No multicore Unicorn or P/E topology |
| 7 | Older releases | Pre-26 watches (`Watch1`–`6`), bridgeOS, iOS before 14 and macOS before 11 | ILP32 ABI, missing SDKs or no arm64 image |
| 8 | Host platforms | Requires Apple silicon macOS or glibc Linux on arm64/amd64. Building guest source requires macOS. | Backend and SDK availability |
| 9 | [Missing sysctls](#sysctls-left-out) | Guests see `ENOENT` for unmeasured hardware or release values. | Per key |

## What to fix first

1. **Everyday tools on macOS 27.3.1:** the [commands that differ](tests/commands/known.tsv).
2. **[Release-binary startup](#empirical-surveys):** iOS sandbox filters, network statistics, the real `AppleKeyStore`, `Sandbox` and `AMFI` kexts.

## Silent divergences and deliberate exceptions

### Security, MAC policies and identity

- **Launch constraints.** AMFI's parent constraints are omitted. Launchd reads only code directory hashes in `SpawnConstraint`.
- **Sandbox.** Profiles govern only `bootstrap_check_in` of names no plist has, by programs started outside launchd and by agents; a stacked profile, or an unknown filter or terminal in one, stops the run. Application lacks full validation; extensions and Bastion restrict nothing. Policy call numbers and answers are macOS 27.2.1's on every release but `set_storage_class`, `bastion` and `protected_volume`. FSEvents streams' MAC label errors are source-only.
- **Code signing & AMFI.** System binaries report only the common `csops` status bits (`0x26010b01`), without per-binary AMFI bits; `F_CHECK_LV` checks only for a signature header at offset 0; `AMFI 90` answers are macOS 27's on every release. A copied `/bin/ls` runs (macOS policy kills it).
- **Quarantine & provenance.** `com.apple.provenance` is never attached (`Quarantine 87`/`84` omit `0x200`); `responsibility_spawnattrs_setdisclaim` is not wired.
- **Users, groups, audit & personas.** Command-line processes start with only their primary group; `initgroups` does not query a directory service. Set-ID `exec` does not harden task or debugger ports. Audit sessions never expire; session ID wraparound is source-only. Embedded Mach audit tokens report audit UID 0. macOS logged-in persona `1000` (`usermanagerd`) is absent; embedded platforms return a made-up `system` persona (type 4). CLI processes get their own coalition pair rather than a terminal's.
- **Builtin sandbox profiles (`Sandbox 22`).** Read structurally from the kernelcache (unverified on macOS < 27; the first table is assumed when the `autobox` test table is present).

### Files, volumes and the data volume

- **Permissions & ownership.** Only `open`, `access`, directory-write/sticky checks and path traversal enforce guest modes; mutations (`unlink`, `rename`, `mkdir`, `chmod`, …) run as the host user, so a non-root guest can change what a Mac refuses and root is never refused. Changed owners on a kept data volume are keyed by host inode and lost across copies. Privileged VFS policies (long-path attribute buffers among them) and privileged clone ownership are source-only.
- **In-memory-only metadata.** ACLs (not read from the image), unreadable/unsearchable owner directory modes, symlink modes and `/dev/fsevents` multi-link history do not persist across data-volume runs. User `UF_DATAVAULT` denial covers only `lstat`/`stat`/`getattrlist`/`open`/`access`. On Linux hosts, birthtime is mtime.
- **Asynchronous I/O.** The machine-wide request limit is macOS 27.2.1's `kern.aiomax` (1024) on every release. Accounting through `aio_return` is source-only.
- **Host storage, caching and protection.** On Darwin, `F_PREALLOCATE` can reserve host disk space without extending the file. Sync and cache controls on system-volume files, `F_SPECULATIVE_READ`/`F_SINGLE_WRITER` and `HFSIOC_SET_HOTFILE_STATE` do no host storage work. File protection classes are not enforced (no `EBUSY` on unflushed files; without a data volume `/Library` reports class 3, not 0). `clonefile` copies bytes rather than sharing blocks.
- **`/dev` and paths.** `/dev` lists only implemented devices and open PTYs; `/Users` has only the guest home; `/dev/null`/`zero`/`random`/`urandom` report the host's inode numbers, and `/dev` the root volume's device.
- **Directory enumeration.** The 128 MiB data cap of both `getdirentries` calls is source-only. Native iOS behavior is unverified.
- **System files.** A failed read of the release's files (uncached while offline) is `EIO`, or `SIGBUS` for a page-in (`EFAULT` for the kernel's), source-only; of the shared cache, the Data template or in a Mach trap it stops the run. System-volume files lack xattrs and reject writes; of the Data template's, only a restricted file's storage mark (`com.apple.rootless`) is read, and an OTA's none. On a kept data volume an xattr a run sets is gone the next run, but for that mark. Named forks are not known: a path through `..namedfork/rsrc` is `ENOTDIR`, where a Mac opens the resource fork of a compressed system file (so `fsck_apfs` warns that it cannot open its own) and says `ENOENT` of a file with none. Cryptex grafts and OTA archives lack installed inode numbers; OTA archives lack hard-link counts. `fsgetpath` and `openbyid_np` miss unseen data-volume files. `/dev/fsevents` is absent on iOS and wakes immediately without coalescing.
- **Mounts.** Guest-initiated mounts, unmounts and authorized updates are unsupported. Filesystem watches miss disk-pressure changes unless a driver signals them. Mount ownership, reload, content protection and iOS restrictions are source-only.
- **Volume metadata.** The installed snapshot's name, UUID and transaction ID are absent. APFS role lookup follows the release kernelcache, unmeasured on hardware. `getfsstat` omits volumes beyond root, devfs, Data and Preboot (absent on macOS 11–12). APFS uses `/dev/disk1` without `--restore-disk`. Older releases reuse macOS 27.2.1 flags. iOS reports one unflagged `Macintosh HD`; what an iPhone's `stat` and `statfs` say of `/private/var` is unmeasured. Separate `--mount` paths report root's `statfs` despite cross-volume `EXDEV` errors.

#### The data volume

- **No `/System/Volumes/Hardware`:** Empty directory (factory activation data is in no image); `mobileactivationd` traps.
- **iOS/tvOS/visionOS/watchOS:** No `firmlinks` or Data template; `/private/var` starts as shipped in the root filesystem without first-boot artifacts.
- **Defaults:** Fixed time zones (macOS `US/Pacific`, iOS UTC). `/private/var/select/sh` is absent (so `/bin/sh` warns and falls back to `bash`).

### Processes, memory, IPC and scheduling

- **Process creation & exit.** The main guest's parent is pid 1 (`launchd`), not a shell (`xpcproxy` exits 66 instead of 78). `fork` eagerly copies touched pages instead of copy-on-write. An exited process keeps its memory until the run ends on the Unicorn engine, and the run's own program on every engine. PIDs are never reused in a run. Malformed Mach-O binaries fault instead of returning `EBADEXEC`/`SIGKILL`. `POSIX_SPAWN_SETEXEC` skips orphaned-pgrp checks, and `waitid` reports `CLD_KILLED` for `CLD_DUMPED`. Resetting distinct real and effective IDs at spawn is source-only.
- **Kernel memory reports.** `zprint` and `meminfo` omit dynamic zones and some kernel-only ports. Allocation reporting covers only page tables, managed memory and wired memory; the wired total includes the fixed guest baseline. Privileged queries need allocator history the guest lacks. The iOS entitlement check and omission of kext headers are source-only.
- **Process lists.** `kern.proc` and `proc_listpids` omit `kernel_task` and unstarted daemons. Priorities, sizes and terminals are zeroed. PIDs appear in birth order. `kern.procargs2` omits some launchd keys. `PROC_PIDLISTFDS` includes dyld cache descriptors. PID versions are machine-local and `rec_execcnt` uses the audit token version.
- **Resource usage.** `host_info` fixes RAM at 8 GiB and `host_processor_info` returns zero ticks. `getrusage` and `proc_pid_rusage` count fetches in 16-page units, exclude host downloads and report zero signals and involuntary context switches.
- **Task access.** Privileged processor set rights and task enumeration omit MAC filtering. Split IDs, PID 0 resource limits, privileged memory priorities, task policy and iOS roles, suppression, wakeups, idle sleep and zone queries are source-only.
- **Ports, exceptions & semaphores.** The bootstrap port is a raw number; read task ports do not reject task-only `mach_port_*` mutations; blocked Mach sends lack priority inheritance. Non-fault exception ports (`RESOURCE`, `GUARD`, `CORPSE_NOTIFY`) are never raised; `thread_info` gives a made-up default priority of 31, 0 CPU share, and running for threads that have not run yet; `task_restartable_ranges_synchronize` never triggers; semaphores are not real Mach ports. The kernel queue ceiling is source-only.
- **Scheduling.** Nice values and QoS overrides do not affect CPU time. Eventlink wakeups use the ordinary run queue. Workqueue unbinding, cooperative QoS and direct handoff on blocking signal-and-wait are source-only.
- **Throttling.** Priority and task policy settings, coalition background holds, `process_policy` CPU limits and monitors, `proc_rlimit_control` kinds 2 (a monitor made fatal never ends the process) and 3, `memorystatus_control`, `proc_track_dirty` and VM reclaim rings do not throttle, purge or trigger jetsam.
- **Resource limits.** The initial dyld mapping bypasses `RLIMIT_NOFILE`. Unrecognized ledger layouts truncate reporting after `wired_mem`. `objc_bp_assist_cfg_np` returns `ENOTSUP`. IOKit charges, privileged transfers, wire and file ceilings, write permissions and iOS freezer and process limits are source-only.
- **Memory layout & sharing.** Guest VA space is 44-bit (macOS ≤ 15 `malloc` nano-zone warns without `MallocNanoZone=0`). Out-of-line memory sent in a Mach message arrives as a copy; shared-cache or already partially shared memory cannot be shared via `mach_make_memory_entry`/`mach_vm_remap`. `mach_vm_region` lacks extended information and external pager counts, never coalesces adjacent mappings, reports shared-cache code as `r-x` (a Mac says `r--`), and keeps dyld separate. `mach_vm_remap` of a file copies instead of sharing; `mach_vm_reallocate` stays in place whenever room exists.
- **Signals, timers & cancellation.** Threads blocked in `pthread_mutex_lock`, `mach_msg` or workqueue park are not interrupted by signals. Fault contexts omit `esr`, omit chip bit `0x1000` in `ucontext`, and assume no PAC pointers; unknown instructions stop instead of raising `SIGILL` (except AMX state faults). CPU timers (`ITIMER_VIRTUAL`/`ITIMER_PROF`/`RLIMIT_CPU`) cannot split user from kernel time, target the process rather than the burning thread, and linger in timer-stepping mode for 0.1 s after cancellation. Under `--fast-clock`, warping idle timers moves the guest's wall clock ahead of the host's.
- **kqueue, `poll`, `select` & workloops.** Non-blocking `poll` returning 0 yields to other threads; other busy-wait syscalls do not. `EVFILT_VNODE` misses host-side changes and `NOTE_REVOKE`. On libdispatch kqueues a descriptor's disabled `EV_DISPATCH|EV_UDATA_SPECIFIC` watch is removed at once and a missing one's removal is `ENOENT` only with `EV_RECEIPT` (source-only: `EINPROGRESS`, keeping the first, and `ENOENT` always). On user kqueues, unmeasured descriptor kinds are accepted and never fire; under `EV_CLEAR`, PTYs fire on own reads/writes, socket EOF fires once, and multi-event ordering may differ. Workloop ownership does not reject stale wait/wake flag mismatches. The root exception to `poll`'s descriptor limit is source-only.
- **Pipes and sockets.** Pipe inodes are made up and buffers never shrink under pressure. Host-backed sockets and protocols beyond Unix sockets, TCP and UDP lack `O_ASYNC`. Uncached FIFO hard links require writable mounts on the same volume.
- **IPC.** SysV IPC uses fixed boot limits, wakes waiters FIFO and zeroes kernel-pointer padding in `IPC_STAT`. POSIX checks for other users and root are source-only.
- **Terminals and hooks.** PTYs report zero times, never wake `select(/dev/tty)` and lose undrained output on exit. Signal interruption while opening a replica is unmeasured. `--hook` matches executable basenames, rejects duplicate library basenames and uses `DYLD_INSERT_LIBRARIES`, which setuid binaries ignore.

### Daemons on demand

- **Selection.** Most jobs need `--on-demand`. Jobs with missing executables or users absent from `passwd` are skipped. launchd does not read `dslocal`. Plist log paths are ignored and job output requires `--trace`.
- **Triggers.** Calendar jobs miss later time zone changes. Path rules ignore relative paths and expand `~` only for user agents. `WatchPaths` lacks batching and replay. Registry, event and socket triggers require named daemons or macOS Aqua agents. Internet listeners support only TCP or UDP on loopback or wildcard addresses.
- **Restarts.** Exit triggers cover daemons and macOS Aqua and Background agents. Message triggers skip special ports, exception servers and unknown service options. On iOS, launch timing, queue limits, non-launching check-ins, port resets and exec handling are a Mac's.
- **Domains.** Other users' domains (the Background session's) start their agents only on a message: their `KeepAlive`, `RunAtLoad`, event and socket jobs are not started (a Mac runs `distnoted`'s agent in each), their disabled-job overrides are not read, and a check-in or registration of a name no plist there has stops the run. Routine 207 by a non-root program in the system domain is answered as the system's; a Mac answers 151 and makes the user's domain. Direct `--root` launches use the system domain, unlike a native login with `sudo`. Services supplied by `--agent` or `--daemon` appear in every domain and lack `XPC_SERVICE_NAME` and `XPC_FLAGS`. Entitled per-user lookups are unmeasured. LoginWindow-only path jobs run as root in the system domain, from Apple's documentation.
- **XPC bundles.** Discovery requires a `SystemLibraryTreeState` entry and an `XPCService` dictionary. Custom accounts and apps' own bundles are unsupported. Only `Application` services handle `JoinExistingSession`, `_MultipleInstances`, sandbox profiles and some RunningBoard options. A child of `fork` loses the parent's registered images. On macOS 11 the service waits in AppKit without checking in. The default iOS service type is a Mac's.
- **Wildcard startup (`--on-demand '*'`).** On macOS 27.2.1 the Foundation guest stops as AMFI needs the ECID or, with `--identity`, as `AppleKeyStore` waits for the Secure Enclave. `cryptexd` stops at `FSIOC_GET_GRAFT_INFO` (installed graft files and inode allocations are missing) and `mount_apfs` needs updates to root, Preboot and Data. On iOS, `IOMFB_bics_daemon` faults in CoreFoundation.
- **Legacy launchd jobs.** Job control excludes iOS, monitored jobs and plist jobs. `SubmitJob` requires an absolute executable path. System jobs support only immediate `OnDemand=false` submission, without timer or environment overrides and removal. System behavior, shutdown ordering and privileged queries are unmeasured.
- **Launchd requests.** Event delivery requires a publisher and excludes `DomainInternal` and `RequireTrusted` streams. `AppleQEMUGuestAgent` exits 1 after I/O Registry stream check-in. Job attributes (`712`) use alphabetical service order. Job manager requests `1001`, `1004` and `1008` lack dynamic submission. Request `301` omits some XPC and extension values. Request `905` lacks monitor registration. Ambiguous jetsam files block startup.
- **Socket activation.** Check-in lacks Bonjour. `SecureSocketWithKey` requires an Aqua agent and a unique key. Other socket types and iOS use a Mac's UDP restart timing and receive thresholds. Multicast reactivation and Unix datagram timing for installed agents are unmeasured.
- **Containers and helpers.** `secinitd`, `trustd`, `opendirectoryd` and `authd` start by themselves only on a virtual Mac with `--identity`; elsewhere `secinitd`, `containermanagerd*` and `trustd*` need activating, and `id` finds no groups. With `authd`, macOS 11's `configd` needs the application firewall's kext, not loaded. Storage classes get dynamic numbers from `04`, even where SIP clears them. `opendirectoryd` gets no kernel identity lookups, `authd` no EndpointSecurity clients, the detached session's background exception port nothing.
- **Network policy.** NECP stores policies without enforcing them. Statistics lack delegated PID and UUID filters. Skywalk lacks channel creation, provider metadata and privileged cross-controller visibility.
- **Known daemon failures.** `AppleCredentialManagerDaemon` hits a null kext access at startup on both 27.2.1 images (macOS `AppleCredentialManagerUserClient::start`). `SecKeyCreateRandomKey` requires `kSecUseDataProtectionKeychain` (non-permanent): macOS's default is legacy CDSA behind `securityd`. `audiomxd`, `cloudd` and `coreauthd` retry services not started (`com.apple.BluetoothServices`, refused 1102; `nsurlsessiond`). `scsid` as non-root waits forever; `watchdogd` traps without `IOWatchdog`; `kernelmanagerd` traps on `/var/db/KernelExtensionManagement/Staging` as non-root.

### The I/O Registry

Only the restore image's device tree (`IODeviceTree`), `IOPMrootDomain` (macOS), `IOResources` and lazily loaded real kexts are present.

- **Omitted properties.** Boot-loader placeholders and the image's all-zero properties are omitted, so some a real device has as zeros (`has-exclaves`) are missing and `pmap-io-ranges` is shorter than a live one. `unique-chip-id` and `/chosen`'s `mac-address-*` are made up with `--identity` (an iPhone's addresses in a Mac's form, unmeasured).
- **Missing entries.** No serial number, `boot-uuid` or macOS platform UUID without `--identity` (`gethostuuid` then answers one fixed UUID, where the kernel would wait for the property); empty `/options` (NVRAM) outside `VirtualMac2,1`; no boot-loader `/chosen` children; no `IOKitDiagnostics` (so `ioalloccount` and `ioclasscount` exit 71) or `OSPrelinkKextCount`; entry order follows the raw device tree, not live order. `IOPower:/` (`IORootParent`) answers only the 5 encoded identity properties, on macOS with `--identity`. `IOPMrootDomain` never changes state.
- **Driver catalogue.** No boot monitor or DriverKit program runs: a dext the kernel matches (`IOUserDockChannelSerial`, through `kernelmanagerd`) stops the run and holds the platform expert busy until the kernel gives up, after 120 s (source-only), so `storagekitd` and `diskutil list` wait. iOS metadata and inactive DriverKit entries are source-only. `IONetworkStack` faults on a null read on iOS 27.2.1. Device-tree nodes are generic `IOService` instances with incomplete retain counts.
- **`IOResources`.** Only `IOKit` and `IOBSD` count as published at boot. A resource named only by a waiting personality is assumed to be published by a program. Drivers start on first lookup, lack a plane location and require the exact class or the iOS `IOCoreSurfaceRoot` alias. Stripped iOS `FairPlayIOKit` → `fairplayd` RPC is unverified.
- **The kernel's own IOKit boot (platform expert, root power domain, NVRAM).** Only on `VirtualMac2,1`, and with `--identity` on other Macs from macOS 15.6. Not on iPhones, whose kernels have no symbols for IOKit's boot functions. Elsewhere no driver of the Mac's own hardware starts and the NVRAM is empty at each start.
  - The virtual Mac runs macOS 15.6.1 to 27.3.1, only with `--identity` (AMFI needs `unique-chip-id`). macOS 11 has no `VirtualMac2,1`; 12 needs the kernel's zone startup, not run; 13 and 14 are untested; on 15.0 the first entitled process (`powerd`) stops the run, AMFI making entitlements only of a signature it validated.
  - Config register 1 (strong identity) answers `ENOENT`, its real value being an Apple-certified key only Apple's Virtualization service has, so `AppleVirtualPlatformIdentityService` does not start and nothing vouches for the device (as iMessage's IDS registration needs).
  - There is no FairPlay device (virtio `106b:1a08`, which `AvpFairPlayDriver` drives on a real one). Its host side is Apple's Virtualization service forwarding to the host's FairPlay, by entitlements only Apple's programs have. So `adid`, which in a virtual machine (`kern.hv_vmm_present` 1) provisions only through it, fails provisioning with `-43004`, and AuthKit gives no anisette (`-8004`), so no Apple ID signs in.
  - Raw reads of a kernel thread's process and credential fields see zeros.
  - A new data volume's effaceable storage is formatted and `AppleKeyStore` makes its keys by its own reset, as a restore does by the keystore's code (not watched); the xART lacks the restore's AP ticket (`aptk`) and an install's system keybag.
  - Only `VirtualMac2,1` has a disk slot, and the guest's files do not come through it: only kexts and device nodes see the disk (`--disk` or `--restore-disk`). `--restore-disk` (only with `--identity`) adds empty Preboot and Data volumes but no Recovery, Update or VM volume (Data is `disk1s3`), and offers neither discard nor write-zeroes (a Mac's has `Unmap`). The kernel's file and buffer calls are source-only.
  - Without a [desktop session](#desktop-and-apps), login uses the release's `security` command with an empty password. Only `loginwindow` performs `AKSIdentityLogin` and starts the full session.
  - Secondary CPUs are not booted. Of platform devices only the AES engine (without hardware descrambler function 1), the GIC (interrupts go only to processor 0, between kext calls and waits) and the PCIe host with the auxiliary storage (MSI-X only, no INTx) are modelled.
- **Notifications.** `io_service_add_notification_bin_64` misses later kext events without a booted IOKit service plane and exported matching notifier. Termination does not defer destruction of the service port. `io_service_add_interest_notification_64` delivers events only from kext-run services (missing `IOPMrootDomain`'s initial message).
- **Real kext execution (`IOSurface`, `IOCryptoAcceleratorFamily`, `FairPlayIOKit`).**
  - Only `MH_FILESET` kernelcaches (macOS 11+, iOS 16+); not `Sandbox`, `AMFI` beyond credential entitlements, or `AppleKeyStore` outside `VirtualMac2,1`. Elsewhere there is no Secure Enclave (its firmware is encrypted): `AppleKeyStore` opens on a Mac with `--identity` and stops at the first call needing it; on iOS, and on macOS 11.0.1 when `opendirectoryd` opens `odgroups`, it stops before, as opening it asks the platform expert whether the root is secure (`SecureRoot`) and none has started. Answered for a trial on iOS 27.2.1, the next wait is the Secure Enclave's: `containermanagerd`, `tccd` and `securityd` each wait without end for `AppleSEPManager`. On iOS 18.0 and 26.0 `AppleMobileFileIntegrity` panics as its MAC policy starts.
  - On stripped kernelcaches where `lck_mtx_sleep`/`assert_wait` are not found, kext-started threads do not run; unfound thread-call/event-source hooks are accepted and never run (so a command gate's actions answer `kIOReturnNotReady`, measured on iOS 27.2.1); the kext's own `OSKext` handle returns 0 for every method; unpatched kernel functions run against an absent kernel. Of the kernel's locks only an `IORecursiveLock` (a work loop's gate) is waited for when another thread holds it; an `IOLock`, `lck_mtx` or spin lock is taken at once.
  - macOS 12.0.1 is untested; on 12.6 a missing `ExtensionFoundation` range blocks the offline `iosurface` run. Stripped iOS kernels are tested only on 18.0, 18.7.12 and 27.2.1.
  - **Deliberate exception (`IOAESAccelerator`).** Hardware UID key slots (`0x899`–`0x89c`) are silicon fuses, so `performAES` derives a deterministic per-machine key from `hostUUID`.

### Networking

#### Loopback, local sockets and control protocols

- **Local sockets & `SCM_RIGHTS`.** Closed cycles of descriptors sent via `SCM_RIGHTS` leak. On a kernel with the older mbuf layout (macOS 11.0.1's: MLEN 224, MHLEN 80), local socket buffer accounting stops the run; only the later layout's charges are modelled. Queued kernel event wait flags are source-only.
- **Loopback TCP & UDP.** TCP has fixed buffers (`146988`/`408300`, no autotuning), sequential ephemeral ports from `49152`, immediate resets except while awaiting a zero-window probe, non-blocking `ECONNREFUSED`, no-op keepalive options and macOS 27.2.1's `TCP_INFO`/`TCP_CONNECTION_INFO` sizes everywhere. `TCP_INFO` of a connection under way stops the run, so `NSURLSession` to `127.0.0.1` needs `--missing`. UDP delivery is synchronous, `ECONNREFUSED` more consistent than a Mac's, and multicast loops back only when set. Implicit privileged ports, root listeners' privilege inheritance, root creation flags and workqueue socket filters are source-only.
- **ICMP and raw IP.** What only root sees is source-only: raw sockets' options and sends (`IP_HDRINCL`, `IPV6_CHECKSUM`), the kernel's answer to an echo request (ttl and hop limit 64), timestamp and ICMPv6 echo requests handed to raw sockets, and a socket's own IPsec policies; so are queued ICMP byte counts. Without `--network` raw packets to other hosts fail with `ENETUNREACH` or `EHOSTUNREACH`.
- **Routing.** Without a network card, `SYSPROTO_EVENT` reports only loopback `SIOCAIFADDR`, `PF_ROUTE` updates cover only loopback addresses and `configd`'s loopback and multicast routes (`224.0.0.0/24`), and under `--network` routing table reads return `ENOENT`.
- **Control sockets.** `SYSPROTO_CONTROL` covers only `com.apple.netsrc`, `com.apple.network.statistics` and `com.apple.net.netagent`. NECP ignores stored agents. Bind-only options, NECP routing, entitlement checks, agent triggers and interface guidelines are source-only.
- **A virtual Mac's sound device.** `VirtualMac2,1` has a machine's with no speaker or microphone: what is played is taken at its rate and heard by nobody, and what is recorded is silence. `coreaudiod` tells of each buffer with `work_interval_ctl` operation 6, which the kernel's source does not have, and is refused, which stops no sound.
- **A virtual Mac's network card.** Only `VirtualMac2,1` with `--network` has one (`en0`, under Apple's `AppleVirtIONetwork`). Compared with the VM:
  - `ifconfig en0` has no `options`, `media` or `status` lines: the kext sets no capabilities and answers `SIOCGIFMEDIA` with `EOPNOTSUPP`, where the VM's `en0` is a native Skywalk interface.
  - Only multicast UDP (mDNS) leaves by the card, other sockets by the host's, and only ARP replies and IPv4 UDP to the machine or to all come in by it. bpf and `PF_NDRV` bind only to the card; `PF_NDRV` takes only an ether type (no 802.2 SAP or SNAP).
  - Names are answered by the release's `mDNSResponder` only with `--identity` (otherwise by `emulator/dns.go`).
  - Under heavy host load (load average near 20), `scutil --dns` can show one empty resolver and `scutil --nwi` no interface for the whole run, though `configd`'s store has the service; cause not found.
- **No-network defaults.** Without `--network`, only `lo0` exists. `NET_RT_IFLIST*` reports zero packet/byte counters, omits mDNS multicast groups and, even under `--network`, the host's external interface. `SIOCSDEFIFACE_IN6` creates no route.

#### TCP beyond the machine

With `--network` (tested manually, not in `tests/matrix.sh`):

- **Buffering & timing.** Guest TCP buffers stack on host buffers; a reset while not reading shows at the next call, not in `poll`/`kevent`, and drops unread host bytes; closing with host writes pending delays the reset; shutdown waits up to 5 s for them. `com.apple.netsrc` counts only loopback connections; UDP `SIOCGCONNINFO` omits pending errors. Network statistics of established TCP, multicast, external or unfiltered closing sources stop the run; watches, last-owner filters, page sizes and traffic counts follow xnu's source without live host subscriptions. Polls do not yield early on kernel lock contention.
- **External interface, DNS & ICMP.** The external interface is the host's (a `VirtualMac2,1`'s card, above), without MAC address or signatures, and there is none on Linux; `SIOCGIFCONF` lists only `lo0`; interface marks are guest-only. ipswrun, not `mDNSResponder` (but on a virtual Mac with the card and `--identity`), answers names: without interface, cache or negative-TTL metadata on macOS, only `A`/`AAAA` with a 60 s TTL on Linux, and a browse with `kDNSServiceErr_Unsupported` (`ippfind` exits 2, not 1). On Linux, outbound ICMPv4 makes up its IPv4 header (TTL 64) and needs `ping_group_range`; external IPv6 is unit-tested only and outbound TCP untested (buffer sizes report doubled).

## Sysctls left out

Unmeasured values return `ENOENT`:

- `hw.cpufamily` / `hw.cpusubfamily` for unlisted devices (commpage family = 0).
- Cache sizes (`hw.l1*`/`l2*`) and `hw.perflevel0` details beyond core counts on non-M1–M4 devices.
- `kern.version` / `kern.osrelease` when the kernelcache cannot be read (`osrelease` falls back to build prefix).
- On iOS, `kern.monotonicclock`, `kern.monotonicclock_usecs`, `vfs.generic.maxtypenum`, `vfs.generic.conf`, `vfs.generic.vfsidlist`, `vfs.generic.apfs.rosp`, `security.mac.amfi.developer_mode_status` / `_resolved`, `kern.bootuuid` and `kern.apfsprebootuuid`.

Other sysctl differences:
- The [macOS filesystem table](tests/survey/vfstable.c) uses fixed registrations from 27.2 and 27.2.1. `security.mac.amfi.developer_mode_status` is 1 on every macOS release (measured on 27.2 only).
- No bridge clock supplies timestamps. The zero conversion rate on iOS is source-only.
- Pre-A14 `chipFeatures` come from LLVM definitions; post-A14 features (`AFP`, `SME`, `SME2`) reflect the host CPU; DIT, SHA-3 and SHA-512 instructions are reported absent (`0`).
- `kern.boottime` starts at epoch 0 of machine uptime.
- Privileged sysctl writes other than `kern.hostname` are unimplemented. Hostname writes as root and embedded name visibility are source-only. Permission checks on iOS use metadata measured on macOS 27.2.1.

## Empirical surveys

What [binary surveys](tests/survey/run.sh) of `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin` and `/usr/libexec` find [differs](tests/survey/score.py) from a [macOS VM](tests/survey/native.pl) (Mach routine names follow xnu's `.defs`, unverified live):

- **macOS 27.2.1 binaries** (`VirtualMac2,1` with `--identity` and `--network`). Most differences are [launch constraints](#security-mac-policies-and-identity). Others:
  - `fsck` exits 8, not 65: without `--restore-disk` the root's device, `/dev/disk1`, is not in `/dev`.
  - `IOAccelMemory` exits 1: nothing starts `AppleParavirtGPU`, so there is no `IOAccelerator`.
  - `DevToolsSecurity` exits 152, not 153 (over ssh): the run's program has a Terminal's session (`0x6030`, graphic and console access) though nobody logged in, so `authd` looks for `com.apple.security.agent` in user 501's domain.
  - `scselect` finds no network sets unless `configd` is started.
  - `networkQuality` exits 0 where the VM's exits 1.
- **macOS launch daemons** (27.2.1, `VirtualMac2,1` with `--identity`, root; against `launchctl print` on a VM):
  - `xprotectd`'s EndpointSecurity `newUserClient` asks for `kernproc`'s credential through `p_proc_ro`, which the host's processes do not have (`zone_require_ro failed`).
  - Exit 1 where a Mac runs them, causes not found: `AirPlayXPCHelper` (`com.apple.airplay.agent.services`, an agent's, is refused), `Kerberos.kdc`, `lockd`; `systemstats.analysis` exits 255 and `familycontrols` 0.
  - `WindowServer`, started alone by a message to `com.apple.iohideventsystem` with no `loginwindow`, exits 0 from its main queue 13–20 s after starting; cause not found.
  - Launchd requests missing: `smb.preferences` (801), `deviceconfigurationd` (805 and a non-launching check-in), `kcgend` (821, then `reboot2`).
  - Other single failures: `UserEventAgent` aborts as launchd refuses an event stream (`ESRCH`); `logind` releases a suspended XPC connection; `gssd` locks an `os_once_t` within itself; `mobileactivationd` cannot make its directories; `cryptexd` (`FSIOC_GET_GRAFT_INFO`); `sandboxd` (Sandbox 89/31); `nfsd` (`nfssvc`); `racoon` (`PF_KEY`); `nfcd` (`RootDomainUserClient` method); `PerfPowerServices` (wake properties of the power root); `vsdbutil` (`mount_apfs` updates); `triald.system` (`mincore` of reusable pages); `bootpd` (a UDP option); `softwareupdated` (`fsctl` `0x20006832`). `eoshostd`, `xartstorageremoted` and `sntpd` fail run directly.
- **iOS 27.2.1** (`iPhone15,2`, not compared with an iPhone):
  - Most traps and launch daemons (`nsurlsessiond`, `FileProvider`, many through `containermanagerd`) stop at `AppleKeyStore`'s asking for the platform expert ([real kext execution](#the-io-registry)). `lockdownd` cannot make `/private/var/root/Library/Lockdown` as `mobile`, `watchdogd` finds no watchdog driver, and `fskitd` panics in `lifs` at `vfs_fsadd`.
  - Aborts: `fusiond` and `latticed` link frameworks in neither the dyld cache nor the file system (`FusionPluginKit`, `SystemServiceMonitor`); `cryptexd` gets `EACCES` from `mkdirat` as `mobile`; `usermanagerd` fails to load its persona manifest; `launchd_cache_loader` finds a cdhash not in the trust cache.
  - Waits in NanoRegistry once `com.apple.nano.nanoregistry.paireddeviceregistry`, not started on demand, is not found.
  - Missing calls: launchd memory counters for `ltop`, the entitlement filter for `nlcd`'s `mach-register` rule, `applekeystored`'s interest notification on `AppleKeyStore`, and launchd job attributes for `ThreadCommissionerService` and `threadradiod` (`712`) and `runningboardd` (`719`).
  - On a fresh volume `fileindexerd` waits for Setup Assistant after the first-unlock and setup notifications; keybag unlock and indexing are unverified.
  - **MobileGestalt:** `com.apple.MobileGestalt.plist` keys (`MarketingName`, screen dimensions, `DeviceSupportsFaceID`) and boot-loader IDs (`ChipID`, `BoardId`, `DieId`, `UniqueDeviceID`) return null or fallbacks.
  - **Keychain:** Entitled `SecItemAdd` fails with `errSecNotAvailable` (`-25291`), `AppleKeyStore` not running.
- **Spotlight (macOS 27.2.1).** On `Macmini9,1` Disk Arbitration finds no media for root, Data or Preboot, so `mds` has no volume to index. On `VirtualMac2,1` with `--identity --restore-disk --root`, and `com.apple.metadata.*`, `com.apple.mdworker.*` and `com.apple.lsd.*` on demand, `mdfind` finds a file made on the data volume by its name and by what is in it, and the release's apps, but `mds` stops at the sandbox extensions it hands its workers for the apps on the data volume outside `/Applications` (Script Editor's templates, Image Capture's helpers): whether a folder named as an app is one, which their storage class hangs on, was not found (told ENOSYS under `--missing`, so those are not imported). `lsd` stops at whether a file is in a cryptex grafted into Preboot (`FSIOC_GET_GRAFT_INFO`), which a Mac answers only a program with an entitlement a probe cannot hold with SIP on, and of which this Preboot has no disk images to name; answered with an error under `--missing`, `lsd` takes the file as in none.

## Platforms, backends and image formats

- **Exclaves.** `exclaves_ctl_trap` on `VirtualMac2,1` answers as the macOS 27.2.1 kernelcache and xnu's source say, unmeasured. A Mac with an M4 or M5, which may have exclaves, stops once `logd` starts.
- **Linux arm64 `/dev/kvm`:** Unmeasured on non-Apple arm64 silicon (Graviton/Ampere/ARMv8.0–8.2 UNDEF fallbacks); Linux `/dev/null` and `/dev/zero` ignore `lseek` and return `EINVAL` for `ftruncate`/`fsync`.
- **AMX coprocessor:** Hosts other than M1–M4 Macs emulate it in Go; non-M4 guests get M3 semantics (a superset of M1/M2).
- **CPU profiles:** Hypervisor.framework runs no guest while the process has a profiling timer (`pprof.StartCPUProfile`), measured on macOS 27.3. A run started then fails; one going on stands still until the profile ends.
- **Unicorn** is about 13× slower than Hypervisor.framework.
- **Compressed image members & formats (`rangefs`, `dyldcache`):** Disk images in deflate-compressed ZIP members (macOS 13–14, iOS/tvOS 16–17, OTAs) cannot be read by HTTP range and require `--stream-compressed`. iOS 12–13 root directories cannot be read by range. `dyldcache` supports slide info v2, v3 and v5 only.
- **Host terminal & output:** Only single-release interactive runs on a host TTY attach `/dev/ttys000`. Multi-release runs and auxiliary guests cap captured stdout/stderr at 64 MB.
- **Older snapshots** can lack a process's bootstrap domain (a changed UID or missing plist then puts it in the wrong one), senders' former credentials, stream allocation history, UDP receive metadata (refused), poll descriptor arrays (refused), event sizes (no delivery to a blocked `kevent`), UDP generation numbers, socket privilege flags and selection state; detached FIFOs keep only their mode.
- **Snapshots across backends:** objects signed with `pacga` fail authentication (`brk #0xc470`) when restored on another `--backend`, Unicorn computing it in software and Hypervisor with the hardware key.
- **Snapshot storage.** Restoring `VirtualMac2,1` discards later NVRAM and xART writes even with `--data`.
- **Snapshot identity.** A snapshot saved without `--identity` cannot be restored with one once its machine has made the device tree.
- **Snapshot connections.** Restoring a host-backed TCP connection returns `ECONNRESET`.

## Desktop and apps

iOS lacks the display and GPU drivers SpringBoard and backboardd need; the macOS desktop is tested only on `VirtualMac2,1` with 27.3.1.

- **Host requirements.** WindowServer requires an Apple silicon Mac running macOS 15.2 or later and `--missing`. Access to graphics devices prevents snapshots.
- **Login.** The login needs individually selected jobs ([`tests/gui/desktop.services`](tests/gui/desktop.services)) and Setup Assistant marked done; without `/var/db/.AppleSetupDone`, Setup Assistant is requested and does not start. Wildcard activation stops in a driver. Without `--restore-disk --identity`, `opendirectoryd` crashes looking up the data volume's `IOMedia`. There is no `/dev/console`.
- **Reliability.** At four CPUs a rare unexplained kext fault ends a run (`IOPerfControlClient::workEndWithContext` from a work loop's thread completing a virtio disk request, `IORegistryEntry::copyProperty`; 1 of 14 logins in the last series). Four CPUs are hardly faster than one: about two of the four wait for the machine's one lock, which a kext call holds throughout (the kexts run on one set of registers and one stack, their mutexes answered as free). `--window` requires one CPU.
- **Display and input.** One 1920×1080 display, no guest pointer, at most about 20 frames per second with `--live`. Keyboard and trackpad need `com.apple.Virtualization.AppleVirtualPlatformHIDBridge` on demand. Scrolling, gestures and host-reserved shortcuts are unavailable.
- **Finder and wallpaper.** Renaming the desktop disk gives error −36. Wallpaper needs `--disk` with an APFS Data volume. The widgets daemon starts about 40 extensions, many of which trap; `WallpaperAgent` times out.
- **App lifecycle.** Apps start before their manager releases them. Launchd's replies to `loginwindow`, `runningboardd` and `launchservicesd` about jobs (routines 1000–1016) come from client code, launchd's own code and Mac logs, unmeasured: they need an entitlement no probe has. Removing a job that still runs (1003), and the jobs of a coalition whose processes run service bundles of their own (1016), stop the call.

| App | Observed failure or required service |
| --- | --- |
| FaceTime, Phone | They stop at "Sign in to FaceTime with your Apple Account", as no Apple ID signs in (see the FairPlay device above); no call was tried. Without `--network` FaceTime says only that there is no internet connection. |
| Music, TV | Tried only up to the welcome they open with. `AirPlayXPCHelper`, which they ask for routes to play to, is left out. |
| Messages | No account and no kept messages: `imagent` aborts, as its database's service, `IMDPersistenceAgent`, is not run (its bundle's `_AllowedClients` is not implemented), so `desktop.services` leaves it out. |
| News | No window, and it does not quit when asked. Cause not found. |
| Activity Monitor | The CPU load under the list says "NaN". Cause not looked for. |
| App Store, Games | "Cannot Connect". Not tried with `--network`. |
| ScreenSaverEngine | Stops in `libsystem_secinit`. |
| System Settings, Spotlight | Search does not find the settings of panes whose App Intents extensions are widget extensions (Wallpaper, Sound, Bluetooth, Date & Time, Battery, Control Center, Notifications, Mouse, Trackpad, Time Machine and AirDrop among them): `systemsettingsagent` reaches those through `chronod` (`com.apple.chronoservices`), which `desktop.services` leaves out, as with it runningboardd soon asks launchd (routine 1010) for an instance of a widget (Journal's) by the UUID of an instance that still runs, which was not measured and stops the run. Command-space opens nothing (`com.apple.Spotlight` is off by flag `IntelligenceFlow/Campo`, as on macOS 27.3). |

## Out of reach under the current rules

- **Metal & GPU:** `MTLCreateSystemDefaultDevice` returns nil (CoreImage/CoreML fall back to CPU where available).
- **Hardware keys** and the data-protection keychain on a Mac with a Secure Enclave or an iPhone need `AppleKeyStore` over the Secure Enclave (`AppleSEPKeyStore`); Sandbox, AMFI and TCC enforcement need the real `Sandbox` and `AMFI` kexts.

## Verification gaps

- **Remaining kext scope:** Untested `IOSurface` selectors beyond create/lock/share/ownership; on iOS giving a surface's memory to another task (`IOSurfaceSetOwnershipIdentity`) stops the run; full offline `AppleTV14,1`/visionOS/`Watch7,1` runs.
- **Timer-sensitive tests under host load:** `ualarm`, CPU limit and 0.3 s sleep tests can race.
- **`os_log` output:** Without a data volume, system logging requires an explicit provider. On macOS 27.2.1, `log show` warns of partial or missing metadata.
