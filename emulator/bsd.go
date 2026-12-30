package emulator

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// handler implements one system call or Mach trap. args is how many registers it takes, which is
// also how many the trace shows; fn returns a result, or a negated errno (BSD calls only).
type handler struct {
	args int
	fn   func(p *Process, a []uint64) int64
}

func constant(v int64) func(*Process, []uint64) int64 {
	return func(*Process, []uint64) int64 { return v }
}

var bsdHandlers map[string]handler

func init() {
	bsdHandlers = map[string]handler{
		// files
		"stat64": {2, sysStat64}, "lstat64": {2, sysLstat64}, "fstatat64": {4, sysFstatat64}, "fstat64": {2, sysFstat64},
		"open": {3, sysOpen}, "openat": {4, sysOpenat}, "open_extended": {6, sysOpenExtended}, "guarded_open_np": {5, sysGuardedOpen}, "open_dprotected_np": {5, sysOpenDprotected}, "openat_dprotected_np": {7, sysOpenatDprotected}, "guarded_open_dprotected_np": {7, sysGuardedOpenDprotected}, "guarded_close_np": {2, sysGuardedClose},
		"fileport_makeport": {2, sysFileportMakeport}, "fileport_makefd": {1, sysFileportMakefd},
		"guarded_write_np": {4, sysGuardedWrite}, "guarded_pwrite_np": {5, sysGuardedPwrite}, "guarded_writev_np": {4, sysGuardedWritev}, "guarded_ftruncate_np": {3, sysGuardedFtruncate}, "change_fdguard_np": {6, sysChangeFdguard}, "close": {1, sysClose},
		"read": {3, sysRead}, "pread": {4, sysPread}, "preadv": {4, sysPreadv}, "write": {3, sysWrite}, "writev": {3, sysWritev}, "pwritev": {4, sysPwritev}, "readv": {3, sysReadv}, "sendfile": {6, sysSendfile}, "socketpair": {4, sysSocketpair}, "sendto": {6, sysSendto}, "recvfrom": {6, sysRecvfrom}, "shutdown": {2, sysShutdown}, "getsockopt": {5, sysGetsockopt}, "setsockopt": {5, sysSetsockopt}, "getsockname": {3, sysGetsockname}, "getpeername": {3, sysGetpeername}, "sendmsg": {3, sysSendmsg}, "recvmsg": {3, sysRecvmsg}, "bind": {3, sysBind}, "listen": {2, sysListen}, "connect": {3, sysConnect}, "connectx": {8, sysConnectx}, "disconnectx": {3, sysDisconnectx}, "sendmsg_x": {4, sysSendmsgX}, "recvmsg_x": {4, sysRecvmsgX}, "accept": {3, sysAccept}, "pwrite": {4, sysPwrite}, "lseek": {3, sysLseek},
		"ftruncate": {2, sysFtruncate}, "fsync": {1, sysFsync}, "fdatasync": {1, sysFdatasync}, "sync": {0, sysSync}, "umask": {1, sysUmask}, "umask_extended": {2, sysUmaskExtended}, "getumask": {0, sysGetumask}, "iopolicysys": {2, sysIopolicysys}, "memorystatus_get_level": {1, sysMemorystatusGetLevel}, "getpriority": {2, sysGetpriority}, "setpriority": {3, sysSetpriority}, "access": {2, sysAccess}, "access_extended": {4, sysAccessExtended}, "unlink": {1, sysUnlink}, "delete": {1, sysDelete}, "exchangedata": {3, sysExchangedata},
		"mkdir": {2, sysMkdir}, "mkdir_extended": {5, sysMkdirExtended}, "rename": {2, sysRename}, "readlink": {3, sysReadlink}, "readlinkat": {4, sysReadlinkat}, "freadlink": {3, sysFreadlink},
		"mkdirat": {3, sysMkdirat}, "rmdir": {1, sysRmdir}, "unlinkat": {3, sysUnlinkat}, "renameat": {4, sysRenameat},
		"renameatx_np": {5, sysRenameatx}, "faccessat": {4, sysFaccessat}, "truncate": {2, sysTruncate}, "fcntl": {3, sysFcntl}, "dup": {1, sysDup}, "dup2": {2, sysDup2}, "dup3": {3, sysDup3},
		"chdir": {1, sysChdir}, "chroot": {1, sysChroot}, "fchdir": {1, sysFchdir}, "chmod": {2, sysChmod}, "identitysvc": {2, sysIdentitysvc}, "necp_session_open": {1, sysNecpSessionOpen}, "necp_session_action": {6, sysNecpSessionAction}, "socket": {3, sysSocket}, "chflags": {2, sysChflags}, "fchflags": {2, sysFchflags}, "fchflagsat": {4, sysFchflagsat}, "fchmod": {2, sysFchmod}, "fchmodat": {4, sysFchmodat}, "fchmod_extended": {5, sysFchmodExtended}, "chmod_extended": {5, sysChmodExtended}, "symlink": {2, sysSymlink}, "symlinkat": {3, sysSymlinkat}, "link": {2, sysLink}, "linkat": {5, sysLinkat}, "stat64_extended": {4, sysStat64Extended}, "lstat64_extended": {4, sysLstat64Extended}, "fstat64_extended": {4, sysFstat64Extended}, "chown": {3, sysChown}, "fchownat": {5, sysFchownat},
		"lchown": {3, sysLchown}, "fchown": {3, sysFchown}, "utimes": {2, sysUtimes}, "futimes": {2, sysFutimes},
		"setattrlist": {5, sysSetattrlist}, "setattrlistat": {6, sysSetattrlistat}, "mkfifo": {2, sysMkfifo}, "mkfifoat": {3, sysMkfifoat}, "mkfifo_extended": {5, sysMkfifoExtended}, "mknod": {3, sysMknod}, "mknodat": {4, sysMknodat}, "getgroups": {2, sysGetgroups}, "fsetattrlist": {5, sysFsetattrlist}, "flock": {2, sysFlock},
		"getxattr": {6, sysGetxattr}, "fgetxattr": {6, sysFgetxattr}, "setxattr": {6, sysSetxattr}, "fsetxattr": {6, sysFsetxattr},
		"listxattr": {4, sysListxattr}, "flistxattr": {4, sysFlistxattr}, "removexattr": {3, sysRemovexattr}, "fremovexattr": {3, sysFremovexattr},
		"ioctl": {3, sysIoctl}, "pipe": {0, sysPipe}, "pipe2": {2, sysPipe2}, "poll": {3, sysPoll}, "fsctl": {4, sysFsctl}, "fsctlat": {5, sysFsctlat}, "ffsctl": {4, sysFfsctl}, "statfs64": {2, sysStatfs64}, "fstatfs64": {2, sysFstatfs64},
		"getattrlist": {5, sysGetattrlist}, "getattrlistat": {6, sysGetattrlistat}, "fgetattrlist": {5, sysFgetattrlist},
		"getattrlistbulk": {5, sysGetattrlistbulk}, "fsgetpath": {4, sysFsgetpath}, "fsgetpath_ext": {5, sysFsgetpathExt}, "openbyid_np": {3, sysOpenbyidNp}, "shm_open": {3, sysShmOpen}, "shmget": {3, sysShmget}, "shmat": {3, sysShmat}, "shmdt": {1, sysShmdt}, "shmctl": {3, sysShmctl}, "shmsys": {4, sysShmsys}, "semget": {3, sysSemget}, "semop": {3, sysSemop}, "semctl": {4, sysSemctl}, "semsys": {5, sysSemsys}, "msgget": {2, sysMsgget}, "msgsnd": {4, sysMsgsnd}, "msgrcv": {5, sysMsgrcv}, "msgctl": {3, sysMsgctl}, "msgsys": {6, sysMsgsys}, "shm_unlink": {1, sysShmUnlink}, "msync": {3, sysMsync},
		"sem_open": {4, sysSemOpen}, "sem_close": {1, sysSemClose}, "sem_unlink": {1, sysSemUnlink}, "sem_wait": {1, sysSemWait}, "sem_trywait": {1, sysSemTrywait}, "sem_post": {1, sysSemPost},
		"getfsstat64": {3, sysGetfsstat64}, "pathconf": {2, sysPathconf}, "fpathconf": {2, sysFpathconf}, "getdirentries64": {4, sysGetdirentries64}, "getdirentriesattr": {8, sysGetdirentriesattr},
		// memory
		"mmap": {6, sysMmap}, "munmap": {2, sysMunmap}, "mprotect": {3, sysMprotect}, "madvise": {3, sysMadvise}, "mincore": {3, sysMincore}, "mlock": {2, sysMlock}, "munlock": {2, sysMunlock},
		"shared_region_check_np":           {1, sysSharedRegionCheck},
		"shared_region_map_and_slide_np":   {6, sysSharedRegionMapLegacy},
		"shared_region_map_and_slide_2_np": {4, sysSharedRegionMap}, "map_with_linking_np": {4, constant(-eNOTSUP)},
		// process
		"exit": {1, sysExit}, "getpid": {0, sysGetpid}, "getppid": {0, sysGetppid}, "posix_spawn": {5, sysPosixSpawn}, "wait4": {4, sysWait4}, "waitid": {4, sysWaitid}, "fork": {0, sysFork}, "vfork": {0, sysVfork}, "__pthread_chdir": {1, sysPthreadChdir}, "__pthread_fchdir": {1, sysPthreadFchdir}, "execve": {3, sysExecve}, "getuid": {0, sysGetuid},
		"geteuid": {0, sysGeteuid}, "getgid": {0, sysGetgid}, "getegid": {0, sysGetegid}, "settid": {2, sysSettid}, "gettid": {2, sysGettid},
		"setuid": {1, sysSetuid}, "seteuid": {1, sysSeteuid}, "setgid": {1, sysSetgid}, "setegid": {1, sysSetegid}, "setreuid": {2, sysSetreuid}, "setregid": {2, sysSetregid},
		"getrusage": {2, sysGetrusage}, "getlogin": {2, sysGetlogin}, "setlogin": {1, sysSetlogin}, "getauid": {1, sysGetauid}, "setauid": {1, sysSetauid}, "getaudit_addr": {2, sysGetauditAddr}, "setaudit_addr": {2, sysSetauditAddr}, "getdtablesize": {0, sysGetdtablesize},
		"issetugid": {0, sysIssetugid}, "persona": {6, sysPersona}, "minherit": {3, sysMinherit}, "sigaction": {3, sysSigaction}, "sigprocmask": {3, sysSigprocmask},
		"__pthread_sigmask": {3, sysSigprocmask}, "__pthread_kill": {2, sysPthreadKill}, "__pthread_markcancel": {1, sysPthreadMarkcancel}, "kill": {3, sysKill},
		"sigaltstack": {2, sysSigaltstack}, "setitimer": {3, sysSetitimer}, "getitimer": {2, sysGetitimer}, "__disable_threadsignal": {1, sysDisableThreadsignal}, "thread_selfid": {0, sysThreadSelfid},
		"bsdthread_register": {6, sysBsdthreadRegister}, "bsdthread_create": {5, sysBsdthreadCreate},
		"bsdthread_terminate": {4, sysBsdthreadTerminate}, "__semwait_signal": {6, sysSemwaitSignal},
		"sigsuspend": {1, sysSigsuspend}, "__sigwait": {2, sysSigwait}, "kevent_qos": {8, sysKeventQos}, "kqueue_workloop_ctl": {4, sysKqueueWorkloopCtl}, "kevent": {6, sysKevent}, "kevent64": {7, sysKevent64}, "kevent_id": {8, sysKeventID}, "psynch_mutexwait": {5, sysPsynchMutexwait}, "psynch_mutexdrop": {5, sysPsynchMutexdrop}, "psynch_cvwait": {8, sysPsynchCvwait},
		"psynch_cvsignal": {8, sysPsynchCvsignal}, "psynch_cvbroad": {7, sysPsynchCvbroad}, "psynch_cvclrprepost": {7, sysPsynchCvclrprepost},
		"psynch_rw_rdlock": {5, sysPsynchRWRdlock}, "psynch_rw_wrlock": {5, sysPsynchRWWrlock}, "psynch_rw_unlock": {5, sysPsynchRWUnlock}, "bsdthread_ctl": {4, sysBsdthreadCtl}, "workq_open": {0, sysWorkqOpen},
		"workq_kernreturn": {4, sysWorkqKernreturn}, "kdebug_trace64": {0, constant(0)}, "kdebug_trace": {0, constant(0)},
		"kdebug_trace_string": {0, constant(0)}, "kdebug_typefilter": {2, sysKdebugTypefilter}, "getentropy": {2, sysGetentropy},
		"ptrace": {1, sysPtrace}, "select": {5, sysSelect}, "pselect": {6, sysPselect}, "kqueue": {0, sysKqueue}, "guarded_kqueue_np": {2, sysKqueue}, "csops": {4, sysCsops}, "csops_audittoken": {5, sysCsopsAuditToken}, "csrctl": {3, sysCsrctl}, "getrlimit": {2, sysGetrlimit},
		"setrlimit": {2, sysSetrlimit}, "gettimeofday": {3, sysGettimeofday}, "settimeofday": {2, sysSettimeofday}, "adjtime": {2, sysAdjtime}, "ntp_gettime": {1, sysNtpGettime}, "ntp_adjtime": {1, sysNtpAdjtime}, "setprivexec": {1, sysSetprivexec}, "pid_suspend": {1, sysPidSuspend}, "pid_resume": {1, sysPidResume}, "pid_shutdown_sockets": {2, sysPidShutdownSockets}, "__mac_syscall": {3, sysMacSyscall},
		"abort_with_payload": {6, sysAbortWithPayload}, "terminate_with_payload": {6, sysTerminateWithPayload},
		"panic_with_data": {5, sysPanicWithData}, "mremap_encrypted": {5, sysMremapEncrypted},
		"ledger":         {4, sysLedger},
		"__channel_open": {2, sysChannelOpen}, "__channel_get_info": {3, sysChannelFD},
		"__channel_sync": {3, sysChannelFD}, "__channel_get_opt": {4, sysChannelFD}, "__channel_set_opt": {4, sysChannelFD},
		"necp_match_policy": {3, sysNecpMatchPolicy}, "thread_selfcounts": {3, sysThreadSelfcounts},
		"searchfs":  {6, sysSearchfs},
		"telemetry": {6, sysTelemetry}, "register_uexc_handler": {0, sysRegisterUEXC},
		"netagent_trigger": {2, sysNetagentTrigger}, "net_qos_guideline": {2, sysNetQoSGuideline},
		"sfi_ctl": {4, sysSFICtl}, "sfi_pidctl": {4, sysSFIPidctl},
		"__nexus_get_opt": {4, sysNexusGetOpt}, "__nexus_set_opt": {4, sysNexusSetOpt},
		"__mach_bridge_remote_time": {1, sysBridgeRemoteTime},
		"mach_eventlink_signal":     {2, sysEventlinkSignal}, "mach_eventlink_wait_until": {5, sysEventlinkWait}, "mach_eventlink_signal_wait_until": {6, sysEventlinkSignalWait},
		"os_fault_with_payload": {6, sysOSFaultWithPayload}, "ulock_wait": {4, sysUlockWait}, "ulock_wait2": {5, sysUlockWait2},
		"ulock_wake": {3, sysUlockWake}, "proc_rlimit_control": {3, sysProcRlimitControl}, "proc_info_extended_id": {8, sysProcInfoExtendedID}, "initgroups": {3, sysInitgroups}, "setgroups": {2, sysSetgroups}, "memorystatus_control": {5, sysMemorystatusControl}, "memorystatus_available_memory": {0, sysMemorystatusAvailableMemory}, "necp_open": {1, sysNecpOpen}, "necp_client_action": {6, sysNecpClientAction}, "__nexus_open": {2, sysNexusOpen}, "__nexus_register": {5, sysNexusRegister}, "__nexus_deregister": {3, sysNexusDeregister}, "__nexus_create": {5, sysNexusCreate}, "__nexus_destroy": {3, sysNexusDestroy}, "proc_info": {6, sysProcInfo}, "getpgrp": {0, sysGetpgrp}, "getsid": {1, sysGetsid}, "task_read_for_pid": {3, sysTaskReadForPID}, "task_inspect_for_pid": {3, sysTaskInspectForPID}, "reboot": {2, sysReboot}, "setsid": {0, sysSetsid}, "setpgid": {2, sysSetpgid}, "clonefileat": {5, sysClonefileat}, "fclonefileat": {4, sysFclonefileat}, "getpgid": {1, sysGetpgid}, "sigreturn": {3, sysSigreturn}, "__pthread_canceled": {1, sysPthreadCanceled}, "sigpending": {1, sysSigpending}, "gethostuuid": {2, sysGethostuuid}, "sysctl": {6, sysSysctl}, "sysctlbyname": {6, sysSysctlbyname},
		"nfssvc": {2, sysNfssvc}, "acct": {1, sysAcct}, "vfs_purge": {0, sysVfsPurge}, "quotactl": {4, sysQuotactl}, "auditon": {3, sysAuditon}, "process_policy": {7, sysProcessPolicy},
		"thread_selfusage": {0, sysThreadSelfusage}, "audit_session_self": {0, sysAuditSessionSelf}, "audit_session_port": {2, sysAuditSessionPort}, "audit_session_join": {1, sysAuditSessionJoin},
		"debug_syscall_reject": {2, sysDebugSyscallReject}, "debug_syscall_reject_config": {3, sysDebugSyscallReject},
		"log_data": {4, sysLogData}, "record_system_event": {4, sysRecordSystemEvent},
		"oslog_coproc_reg": {4, sysOslogCoprocReg}, "oslog_coproc": {4, sysOslogCoproc},
		// the calls of before a file's number had 64 bits (legacy.go)
		"stat": {2, sysStat}, "lstat": {2, sysLstat}, "fstat": {2, sysFstat}, "fstatat": {4, sysFstatat},
		"stat_extended": {4, sysStatExtended}, "lstat_extended": {4, sysLstatExtended}, "fstat_extended": {4, sysFstatExtended},
		"statfs": {2, sysStatfs}, "fstatfs": {2, sysFstatfs}, "getfsstat": {3, sysGetfsstat}, "getdirentries": {4, sysGetdirentries},
		// The reader and writer locks' calls the pthread kernel extension keeps and no longer does
		// anything in, each with the one answer measured on macOS 27.2.1 whatever it is given:
		// turning a lock held for writing into one for reading and back is done (0) with nothing
		// done (the others, which fail, are in trivial). peeloff, of a multipath socket's subflows,
		// is the same: xnu's source has it return 0 and nothing else, and so it measured for
		// descriptors there are and are not.
		"psynch_rw_downgrade": {5, constant(0)}, "psynch_rw_upgrade": {5, constant(0)}, "peeloff": {2, constant(0)},
		// calls a kernel keeps for those it trusts, and a few more of the system's (gated.go)
		"undelete":   {1, constant(-ePERM)},
		"coalition":  {3, constant(-ePERM)},
		"usrctl":     {1, constant(-ePERM)},
		"pivot_root": {2, constant(-ePERM)},

		"system_override":            {2, refusedWithout("system_override", ePERM, "com.apple.private.kernel.system-override")},
		"proc_trace_log":             {2, refused("proc_trace_log", ePERM, true)},
		"fs_snapshot":                {6, refused("fs_snapshot", ePERM, true)},
		"stack_snapshot_with_config": {3, refused("stack_snapshot_with_config", ePERM, true)},
		"microstackshot":             {3, refused("microstackshot", ePERM, true)},
		"grab_pgo_data":              {4, refused("grab_pgo_data", ePERM, true)},
		"tracker_action":             {3, sysTrackerAction},
		"graftdmg":                   {4, refused("graftdmg", ePERM, true)},
		"ungraftdmg":                 {2, refused("ungraftdmg", ePERM, true)},

		"kas_info":         {3, refused("kas_info", ePERM, false)},
		"audit":            {2, embeddedNoAudit(refused("audit", ePERM, false))},
		"auditctl":         {1, embeddedNoAudit(refused("auditctl", ePERM, false))},
		"getfh":            {2, refused("getfh", ePERM, false)},
		"fhopen":           {2, refused("fhopen", ePERM, false)},
		"proc_uuid_policy": {4, refused("proc_uuid_policy", ePERM, false)},
		"coalition_ledger": {4, refused("coalition_ledger", ePERM, false)},
		"socket_delegate":  {4, refused("socket_delegate", eACCES, false)},

		"settid_with_pid": {2, sysSettidWithPid}, "pid_hibernate": {1, sysPidHibernate},
		"mount": {4, sysMount}, "__mac_mount": {5, sysMacMount}, "fmount": {4, sysFmount},
		"revoke": {1, sysRevoke}, "unmount": {2, sysUnmount}, "funmount": {2, sysFunmount}, "copyfile": {4, sysCopyfile},
		"vm_pressure_monitor": {3, sysVMPressureMonitor},

		"__mac_execve": {4, sysMacExecve}, "__mac_get_proc": {1, sysMacGetProc}, "__mac_get_pid": {2, sysMacGetPid}, "__mac_get_file": {2, sysMacGetFile}, "__mac_get_link": {2, sysMacGetLink},
		"__mac_get_fd": {2, sysMacGetFD}, "__mac_get_mount": {2, sysMacGetMount}, "__mac_getfsstat": {5, sysMacGetfsstat},
		"aio_readv": {1, sysAioReadv}, "aio_writev": {1, sysAioWritev},
		"aio_read": {1, sysAioRead}, "aio_write": {1, sysAioWrite}, "aio_fsync": {2, sysAioFsync}, "aio_error": {1, sysAioError}, "aio_return": {1, sysAioReturn},
		"aio_cancel": {2, sysAioCancel}, "aio_suspend": {3, sysAioSuspend}, "lio_listio": {4, sysLioListio},
		"__mac_set_proc": {1, sysMacSetProc}, "__mac_set_file": {2, sysMacSetFile}, "__mac_set_link": {2, sysMacSetFile}, "__mac_set_fd": {2, sysMacSetFD},
		"crossarch_trap": {4, sysCrossarchTrap}, "work_interval_ctl": {4, sysWorkIntervalCtl}, "coalition_info": {4, sysCoalitionInfo}, "coalition_policy_set": {3, sysCoalitionPolicy(true)}, "coalition_policy_get": {2, sysCoalitionPolicy(false)},
	}
	for name, v := range trivial {
		bsdHandlers[name] = handler{4, constant(v)}
	}
}

// trivial are more calls answered with a constant (negative: errno) and no side effects.
// None answers success: a call that would have done something is implemented, or has no handler
// and stops the run. objc_bp_assist_cfg_np fails as on a
// core without the hardware that assists Objective-C breakpoints, which the emulated one is.
var trivial = map[string]int64{
	"objc_bp_assist_cfg_np": -eNOTSUP,
	"mlockall":              -eNOSYS,  // unimplemented in XNU (measured ENOSYS on macOS 27.2.1)
	"munlockall":            -eNOSYS,  // unimplemented in XNU (measured ENOSYS on macOS 27.2.1)
	"swapon":                -eNOTSUP, // unimplemented on Darwin (measured ENOTSUP on macOS 27.2.1)
	"setsgroups":            -eNOTSUP, // unimplemented in XNU (measured ENOTSUP on macOS 27.2.1)
	"getsgroups":            -eNOTSUP, // unimplemented in XNU (measured ENOTSUP on macOS 27.2.1)
	"setwgroups":            -eNOTSUP, // unimplemented in XNU (measured ENOTSUP on macOS 27.2.1)
	"getwgroups":            -eNOTSUP, // unimplemented in XNU (measured ENOTSUP on macOS 27.2.1)
	"psynch_rw_longrdlock":  -eSRCH,   // no longer done by the pthread kernel extension (measured ESRCH on macOS 27.2.1)
	"psynch_rw_yieldwrlock": -eSRCH,   // the same
	"psynch_rw_unlock2":     -eNOTSUP, // the same (measured ENOTSUP on macOS 27.2.1)
}

// call runs a handler; touching unmapped or inaccessible guest memory yields onFault instead of ending the run.
func (p *Process) call(h handler, args []uint64, onFault int64) (result int64) {
	p.stir()
	prev := p.checkProt
	p.checkProt = true
	defer func() {
		p.checkProt = prev
		if r := recover(); r != nil {
			if s, ok := r.(stop); ok && s.errno != 0 && onFault < 0 { // a system call's (see readfail.go)
				told := "EIO"
				if s.errno != eIO {
					told = "errno " + strconv.FormatInt(s.errno, 10)
				}
				p.readFailed(s.message, told)
				result = -s.errno
				return
			}
			if _, ok := r.(fault); !ok {
				panic(r)
			}
			result = onFault
		}
	}()
	return h.fn(p, args)
}

// descriptorArgs are the arguments of each call that are descriptors, as bits (1 for the first).
// A descriptor is an int, and the kernel reads an int's low half only: a program may leave
// anything in the rest of the register, and the shell does.
var descriptorArgs = func() map[string]uint8 {
	m := map[string]uint8{"dup2": 1 | 2, "dup3": 1 | 2, "sendfile": 1 | 2, "renameat": 1 | 4, "clonefileat": 1 | 4, "fclonefileat": 1 | 2, "renameatx_np": 1 | 4, "linkat": 1 | 4, "symlinkat": 2, "mmap": 16}
	for _, name := range strings.Fields(`fstat64 fstatat64 openat openat_dprotected_np guarded_close_np guarded_write_np guarded_pwrite_np guarded_writev_np guarded_ftruncate_np close read pread preadv write writev pwritev readv
		sendto recvfrom shutdown disconnectx sendmsg_x recvmsg_x getsockopt setsockopt getsockname getpeername bind listen connect accept sendmsg recvmsg pwrite lseek ftruncate fsync fdatasync readlinkat freadlink mkdirat mkfifoat mknodat fsctlat unlinkat faccessat
		fcntl dup fchdir __pthread_fchdir fchmod fchmodat fchflagsat fchmod_extended fstat64_extended fchownat fchown futimes setattrlistat fsetattrlist
		flock fgetxattr fsetxattr flistxattr fremovexattr ioctl fstatfs64 getattrlistat fgetattrlist getattrlistbulk fpathconf getdirentries64 getdirentriesattr
		kevent kevent64 kevent_qos necp_client_action change_fdguard_np fileport_makeport
		fstat fstatat fstat_extended fstatfs getdirentries __mac_get_fd __mac_set_fd`) {
		m[name] = 1
	}
	return m
}()

// int32Args and uint32Args are the remaining 32-bit syscall arguments (signed int / pid_t / id_t
// vs unsigned uint32_t / mode_t / socklen_t / bitmask flags) so upper 32 bits of ARM64 registers
// are ignored as on XNU.
var int32Args = map[string]uint8{
	"fcntl":                2,         // cmd
	"flock":                2,         // operation
	"lseek":                4,         // whence
	"readv":                4,         // iovcnt
	"writev":               4,         // iovcnt
	"preadv":               4,         // iovcnt
	"pwritev":              4,         // iovcnt
	"guarded_writev_np":    8,         // iovcnt
	"pipe2":                2,         // flags
	"dup3":                 4,         // flags
	"fchflagsat":           8,         // atflags
	"shmsys":               1,         // which
	"semsys":               1,         // which
	"msgsys":               1,         // which
	"pathconf":             2,         // name
	"fpathconf":            2,         // name
	"socket":               1 | 2 | 4, // domain, type, protocol
	"socketpair":           1 | 2 | 4, // domain, type, protocol
	"shutdown":             2,         // how
	"listen":               2,         // backlog
	"getsockopt":           2 | 4,     // level, optname
	"setsockopt":           2 | 4,     // level, optname
	"madvise":              4,         // behav
	"sigaction":            1,         // signum
	"sigprocmask":          1,         // how
	"__pthread_sigmask":    1,         // how
	"kill":                 1 | 2,     // pid, signum
	"__pthread_kill":       2,         // signum
	"getpriority":          1 | 2,     // which, who
	"setpriority":          1 | 2 | 4, // which, who, prio
	"setitimer":            1,         // which
	"getitimer":            1,         // which
	"iopolicysys":          1,         // cmd
	"ptrace":               1,         // req
	"select":               1,         // nfds
	"pselect":              1,         // nfds
	"poll":                 4,         // timeout
	"wait4":                1,         // pid
	"waitid":               1 | 2 | 8, // idtype, id, options
	"getpgid":              1,         // pid
	"getsid":               1,         // pid
	"setpgid":              1 | 2,     // pid, pgid
	"getrusage":            1,         // who
	"getgroups":            1,         // gidsetsize
	"initgroups":           1,         // gidsetsize
	"setgroups":            1,
	"__mac_syscall":        2,          // call
	"proc_info":            1 | 2 | 32, // callnum, pid, buffersize
	"csops":                1,          // pid
	"csops_audittoken":     1,          // pid
	"kevent":               4 | 16,     // nchanges, nevents
	"kevent64":             4 | 16,     // nchanges, nevents
	"kevent_qos":           4 | 16,     // nchanges, nevents
	"kevent_id":            4 | 16,     // nchanges, nevents
	"getfsstat64":          2 | 4,      // bufsize, flags
	"getfsstat":            2 | 4,      // bufsize, flags
	"exit":                 1,          // rval
	"access":               2,          // flags
	"faccessat":            4,          // amode
	"workq_kernreturn":     1 | 4 | 8,  // options, affinity, prio
	"bsdthread_ctl":        1,          // cmd
	"setprivexec":          1,          // flag
	"pid_suspend":          1,          // pid
	"pid_resume":           1,          // pid
	"pid_shutdown_sockets": 1 | 2,      // pid, level
	"sendfile":             32,         // flags
}

var uint32Args = map[string]uint8{
	"open":                       2 | 4,            // flags, mode
	"openat":                     4 | 8,            // flags, mode
	"open_extended":              2 | 4 | 8 | 16,   // flags, uid, gid, mode
	"umask_extended":             1,                // newmask
	"mkfifo_extended":            2 | 4 | 8,        // uid, gid, mode
	"mkdir_extended":             2 | 4 | 8,        // uid, gid, mode
	"exchangedata":               4,                // options
	"guarded_open_np":            8 | 16,           // flags, mode
	"open_dprotected_np":         2 | 4 | 8 | 16,   // flags, class, dpflags, mode
	"openat_dprotected_np":       4 | 8 | 16 | 32,  // flags, class, dpflags, mode
	"guarded_open_dprotected_np": 8 | 16 | 32 | 64, // flags, class, dpflags, mode
	"fstatat64":                  8,                // flag
	"fstatat":                    8,                // flag
	"getdirentries":              4,                // count (getdirentries64's is a size_t)
	"unlinkat":                   4,                // flag
	"faccessat":                  8,                // flag
	"linkat":                     16,               // flag
	"fchmodat":                   4 | 8,            // mode, flag
	"chmod":                      2,                // mode
	"fchmod":                     2,                // mode
	"mkdir":                      2,                // mode
	"mkdirat":                    4,                // mode
	"mkfifo":                     2,                // mode
	"mkfifoat":                   4,                // mode
	"mknod":                      2 | 4,            // mode, dev
	"mknodat":                    4 | 8,            // mode, dev
	"fsgetpath_ext":              16,               // flags
	"umask":                      1,                // newmask
	"chflags":                    2,                // flags
	"fchflags":                   2,                // flags
	"fchflagsat":                 4,                // flags
	"chown":                      2 | 4,            // uid, gid
	"lchown":                     2 | 4,            // uid, gid
	"fchown":                     2 | 4,            // uid, gid
	"fchownat":                   4 | 8 | 16,       // uid, gid, flag
	"renameatx_np":               16,               // flags
	"clonefileat":                16,               // flags
	"fclonefileat":               8,                // flags
	"mmap":                       4 | 8,            // prot, flags
	"mprotect":                   4,                // prot
	"minherit":                   4,                // inherit
	"getrlimit":                  1,                // which
	"setrlimit":                  1,                // which
	"setsockopt":                 16,               // optlen
	"bind":                       4,                // namelen
	"connect":                    4,                // namelen
	"sendto":                     8 | 32,           // flags, tolen
	"recvfrom":                   8,                // flags
	"sendmsg":                    4,                // flags
	"sendmsg_x":                  4 | 8,            // how many, flags
	"recvmsg_x":                  4 | 8,            // how many, flags
	"disconnectx":                2 | 4,            // association, connection
	"recvmsg":                    4,                // flags
	"poll":                       2,                // nfds
	"wait4":                      4,                // options
	"kevent64":                   32,               // flags
	"kevent_qos":                 128,              // flags
	"kevent_id":                  128,              // flags
	"ulock_wait":                 1,                // operation
	"ulock_wait2":                1,                // operation
	"ulock_wake":                 1,                // operation
	"proc_info":                  4,                // flavor
	"csops":                      2,                // ops
	"csops_audittoken":           2,                // ops
}

// These XNU entry points call __pthread_testcancel before checking
// arguments. Their _nocancel counterparts do not. __semwait_signal
// checks at the wait itself, after signaling any paired semaphore.
func cancellationPoint(name string, op uint64) bool {
	switch name {
	case "ulock_wait", "ulock_wait2":
		return op&ulockCancelPoint != 0
	case "read", "write", "open", "close", "wait4", "recvmsg", "sendmsg", "recvfrom", "accept",
		"msync", "fcntl", "select", "fsync", "connect", "sigsuspend", "readv", "writev", "sendto",
		"pread", "pwrite", "waitid", "fdatasync", "poll", "msgsnd", "msgrcv", "sem_wait",
		"aio_suspend", "__sigwait", "pselect", "connectx", "disconnectx", "peeloff", "openat",
		"preadv", "pwritev", "__semwait_signal", "psynch_cvwait":
		return true
	}
	return false
}

func (p *Process) bsd(n int64) {
	p.m.refreshMapped()
	p.usage.events.Unix++
	args := p.args()
	first := args[0]
	indirect := n == 0 && int32(args[0]) != 0
	if indirect {
		// syscall(number, ...), the call by number: the number is in x0, args 0..6 are in x1..x7,
		// and an 8th argument (if the target syscall takes 8) stays on the stack at sp+0x38
		// (matching libsystem_kernel's __syscall wrapper and XNU's unix_syscall).
		n, args = int64(int32(args[0])), append(args[1:len(args):len(args)], 0)
	}
	defer p.timeCall("bsd", n, bsdNames)()
	name, ok := bsdNames[n]
	if !ok {
		name = strconv.FormatInt(n, 10)
	}
	base := strings.ReplaceAll(name, "_nocancel", "")
	h, ok := bsdHandlers[base]
	if !ok && p.unimplemented(fmt.Sprintf("syscall %d %s", n, name), args) {
		p.setX(0, eNOSYS)
		p.carry(true)
		return
	}
	if indirect && h.args > 7 {
		orig := h.fn
		h.fn = func(p *Process, a []uint64) int64 {
			a[7] = p.u64(p.uc.reg(regSP) + 0x38)
			return orig(p, a)
		}
	}
	for i, ints := 0, descriptorArgs[base]|int32Args[base]; ints != 0; i, ints = i+1, ints>>1 {
		if ints&1 != 0 {
			args[i] = uint64(int64(int32(args[i])))
		}
	}
	for i, uints := 0, uint32Args[base]; uints != 0; i, uints = i+1, uints>>1 {
		if uints&1 != 0 {
			args[i] = uint64(uint32(args[i]))
		}
	}
	p.current.arg0, p.current.sleeping = first, base == "__semwait_signal" // what was in the first register, for a call that is made again
	t := p.current
	point := cancellationPoint(name, args[0])
	// __pthread_testcancel(0) only interrupts an actual wait. In
	// particular, the condition wait first drops its associated mutex.
	atWait := t.sleeping || name == "psynch_cvwait"
	if point && !atWait && t.cancel.enabledRequest() {
		p.finishBSD(name, args[:h.args], eINTR, -eINTR)
		return
	}
	if p.heldByFreeze(base, args) { // made again once the volumes are thawed
		return
	}
	p.pathWalk.reset()
	changed, watched := p.changing(base, args), p.vnodeChanging(base, args)
	if len(p.m.hosts) > 0 || len(p.m.dgramHosts) > 0 { // a thread that asks again and again without waiting hears of it too
		p.m.hostEvents()
	}
	if p.takenStops(base, args) {
		p.setX(0, eNOSYS)
		p.carry(true)
		return
	}
	takeOff := p.wear()
	p.inCall, p.calling = true, base
	r := p.call(h, args, -eFAULT)
	if t.state == waiting && t.kind == waitPipe && t.pipeOp.socketIO() {
		// The fileproc held by the call, even through syscall(2).
		// sendfile takes the output socket as its second argument.
		t.pipeOp.number = args[0]
		if base == "sendfile" {
			t.pipeOp.number = args[1]
		}
	}
	heldForThaw := t.state == waiting && t.kind == waitFreeze
	if point && t.state == waiting && !heldForThaw {
		t.cancel.AtPoint = true
		if atWait && t.cancel.enabledRequest() {
			p.interrupt4(t, 0)
		}
	}
	p.inCall = false
	takeOff()
	if heldForThaw { // its registers stay as they were, for the call to be made again once the volumes are thawed
		return
	}
	if base == "searchfs" && r == searchfsRestart {
		// Retry the SVC with its original argument registers, including
		// the syscall number in x0 when invoked through syscall(2).
		p.uc.setReg(regPC, p.uc.reg(regPC)-4)
		p.deliver()
		p.note("searchfs(%s) restart", hexArgs(args[:h.args]))
		return
	}
	if changed != nil {
		p.unlessReadFails(func() { changed(r) })
	}
	if r >= 0 && len(p.m.pathJobs) > 0 {
		p.unlessReadFails(func() { p.m.pathsNamed(base, args) }) // launchd sees a path it keeps a job alive by
	}
	if watched != nil {
		p.unlessReadFails(func() { watched(r) })
	}
	if p.prefixRefused != 0 { // a path it was given is refused by the prefix it was given with (see resolveprefix.go)
		if r >= 0 {
			stopf("%s did what it was asked with a path its /.resolve or /.nofollow prefix refuses", name)
		}
		r = -p.prefixRefused
	} else if r < 0 && p.blocked != 0 { // a directory on the way to a name it was given may not be searched, or a step up in it not taken (see blockedAt, upward)
		r = -p.blocked
	} else if r < 0 && r != -eNOTDIR && len(p.pathsGiven) > 0 && p.underNoDirectory() {
		r = -eNOTDIR
	}
	// getpriority, F_GETOWN and F_PATHPKG_CHECK can return -1 with carry clear.
	// Keep its low word distinct from a handler's negative errno until here.
	x0 := uint64(max(r, -r))
	if base == "lseek" && r == seekBelowZero {
		// Return the full signed offset with carry clear, including -1.
		x0 = uint64(p.fds[args[0]].base().status().at)
		r = 0
	} else if base == "__mach_bridge_remote_time" {
		// This syscall returns all 64 bits of the timestamp and cannot fail.
		x0 = uint64(r)
		r = 0
	} else if r >= 0 && (base == "getpriority" || base == "fcntl" && (int32(args[1]) == 5 || int32(args[1]) == 52)) {
		x0 = uint64(int64(int32(r)))
	}
	p.finishBSD(name, args[:h.args], x0, r)
}

func (p *Process) finishBSD(name string, args []uint64, x0 uint64, r int64) {
	p.setX(0, x0)
	p.carry(r < 0)
	p.deliver()
	p.noteCall(name, args, x0, r)
}

// ---- memory ----

func sysMmap(p *Process, a []uint64) int64 {
	addr, length, flags, fdn, off := a[0], a[1], a[3], a[4], a[5]
	deny := denied(uint32(a[2]))
	fixed := flags&0x10 != 0
	if fixed && (addr&tbiMask < exeBase || addr&tbiMask+length < addr&tbiMask || addr&tbiMask+length > vaLimit) {
		return -eNOMEM
	}
	// limit(unmeasured): For a fixed mapping into a permanent reservation, descriptor and offset errors take precedence. Empty fixed entries inside a guard are also refused.
	reserved := fixed && fixedInReservation(addr, length)
	if flags&0x1000 != 0 { // MAP_ANON
		var canEmpty bool
		var tagged uint8
		// What is given for a descriptor is read as how the memory is to be had, if it is not
		// -1: a tag to know it by, and nothing else here; a bit that names nothing is EINVAL,
		// as the source has it and as measured of 99.
		if how := uint32(fdn); int32(how) != -1 {
			const tag, purgeable, chunk, superpage = 0xFF000000, 0x2, 0x4, 0x70000
			switch {
			case how&^(tag|purgeable|chunk|superpage) != 0:
				return -eINVAL
			case how&^(tag|purgeable) != 0:
				p.unimplemented("mmap of memory in chunks, or of large pages", a)
				return -eNOSYS
			}
			// VM_FLAGS_PURGABLE: memory that may be let be emptied, as vm_allocate's is (see
			// taskkeeps.go), shared or not and whatever may be done with it, as measured
			// (macOS 27.2).
			canEmpty, tagged = how&purgeable != 0, uint8(how>>24)
		}
		if reserved {
			return -eACCES
		}
		var start int64
		if flags&mapShared != 0 && length > 0 {
			// Memory of no file that is shared: a copy of the process has the same memory and
			// not a copy of it, as measured (tests/kernel/memory/vmregion.c).
			shared := p.m.newShared(align(length, pageSize))
			if shared == nil {
				return -eNOMEM
			}
			if !canEmpty {
				shared.references = make(map[uint64]bool)
			}
			start = p.mapShared(shared, addr, align(length, pageSize), 0, fixed, deny)
		} else {
			at, ok := p.alloc(length, allocation{addr: addr, fixed: fixed, name: "mmap", deny: deny})
			if !ok {
				return -eNOMEM
			}
			start = int64(at)
		}
		if r := p.findRegion(uint64(start)); start > 0 && r != nil {
			r.purgeable, r.tag = canEmpty, tagged
			if canEmpty {
				p.m.vmObject(r)
			}
		}
		return start
	}
	f := p.fds[fdn&0xFFFFFFFF]
	if f == nil {
		return -eBADF
	}
	// What is no file cannot be mapped (EINVAL; of a device ENODEV), and nor can a file opened
	// to write only (EACCES), nor one of the system's be mapped to be shared and written: as
	// measured.
	hf, isHost := f.(*hostFileFD)
	sf, isShm := f.(*shmFile)
	cf, isCache := f.(*cacheFile)
	_, isTTY := f.(*ttyFD)
	_, isSem := f.(*semFD)
	switch {
	case f.isDirectory() && flags&mapShared != 0: // of a directory under the home, as measured
		return -eNODEV
	case f.isDirectory(), isStreamFD(f), isTTY:
		return -eINVAL
	case isHost && hf.input() == inputNothing:
		return -eNODEV
	case isHost && hf.accessMode() == 1:
		return -eACCES
	case (isCache || fdKindOf(f) == dataFD) && flags&mapShared != 0 && deny&2 == 0:
		return -eACCES
	case isSem || isShm && flags&mapShared == 0: // a semaphore, and shared memory mapped for oneself: as measured
		return -eINVAL
	case isShm && sf.flags&3 == 0 && deny&2 == 0: // opened to read only and mapped to write: as measured
		return -ePERM
	case isHost && flags&mapShared != 0 && hf.accessMode() == 0 && deny&2 == 0:
		return -eACCES
	case isHost && flags&mapShared != 0 && (off%pageSize != 0 || length == 0):
		return -eINVAL
	case reserved && !isShm: // mapShared checks the shared memory window first.
		return -eACCES
	}
	if isShm && flags&mapShared != 0 {
		// kern_mman adds read for write or execute, then pshm_mmap
		// caps the protection at VM_PROT_DEFAULT (shmstate.c).
		prot := uint32(a[2]) & protAll
		if prot != 0 {
			prot |= protRead
		}
		r := p.mapShared(sf.shared, addr, length, off, fixed, denied(prot&(protRead|protWrite)))
		if r > 0 {
			sf.status().shmAddr = uint64(r)
			p.findRegion(uint64(r)).noRun = true
		}
		if r > 0 && sf.flags&3 == 0 {
			p.findRegion(uint64(r)).readOnly = true
		}
		return r
	}
	if isHost && flags&mapShared != 0 {
		// A file mapped to be shared (see mappedfiles.go). One opened to read only is not
		// mapped to be written (EACCES), and is never made writable after: as measured.
		readOnly := hf.accessMode() == 0
		mf, errno := p.mappedFor(hf)
		if errno != 0 {
			return errno
		}
		// Nothing is written: the mapping is only brought up to what the host's file holds.
		p.m.refreshOne(mf)
		r := p.mapFile(mf, addr, length, off, fixed, deny)
		switch {
		case r < 0:
			p.m.settleLater()
		case readOnly:
			p.findRegion(uint64(r)).readOnly = true
		case mf.writer == nil:
			// XNU ubc_map records the maximum protection. Even a read-only
			// view on a read/write opening counts until the last unmap.
			mf.writer = &hostFileFD{fdBase: fdBase{path: hf.path}, host: mf.host, fseGone: hf.fseGone}
		}
		return r
	}
	name := "?"
	if f.base().path != "" {
		name = f.base().path
	}
	what := allocation{addr: addr, fixed: fixed, kind: fileRegion, name: "mmap:" + name, deny: deny}
	if isCache { // fetched by range, so only the pages the guest touches
		what.file, what.off = cf.cache, off
	} else {
		var errno int64
		if what.data, errno = f.pread(p, off, length); errno != 0 {
			return errno
		}
	}
	start, ok := p.alloc(length, what)
	if !ok {
		return -eNOMEM
	}
	r := p.findRegion(start)
	r.into, r.fileMap = off, true
	if hf, ok := f.(*hostFileFD); ok {
		if id, errno := hf.identity(); errno == 0 {
			r.mapsFile = id
		}
	}
	return int64(start)
}

// sysMprotect changes what a range of pages may be accessed for. An access they do not allow
// ends the run, as the fault ends a process whose signal nothing handles.
func sysMprotect(p *Process, a []uint64) int64 {
	addr := a[0] & tbiMask
	if addr%pageSize != 0 {
		return -eINVAL
	}
	end := addr + align(a[1], pageSize)
	switch p.forbidden(addr, end, uint32(a[2])) {
	case 1:
		return -eNOMEM
	case 2:
		return -eACCES // shared memory that was opened to read only is not made writable, nor System V shared memory made to run, as measured
	}
	p.protect(addr, end, uint32(a[2]&protAll))
	return 0
}

func sysMunmap(p *Process, a []uint64) int64 {
	if a[0]%pageSize != 0 || a[1] == 0 { // as measured
		return -eINVAL
	}
	p.unmap(a[0]&^(pageSize-1), align(a[0]+a[1], pageSize))
	return 0
}

func sysSharedRegionCheck(p *Process, a []uint64) int64 {
	if !p.slideSet {
		return -eNOMEM
	}
	p.write(a[0], le64(p.cache.Base+p.slide))
	return 0
}

type sharedRegionEntry struct {
	f                   fd
	addr, size, fileOff uint64
	prot, most          uint32
}

// Both shared-region calls install entries directly, bypassing alloc.
// Validate the entire list before replacing a mapping or setting the slide.
func (p *Process) mapSharedRegion(entries []sharedRegionEntry) int64 {
	for _, e := range entries {
		if e.size > vaLimit || e.addr > vaLimit-align(e.size, pageSize) {
			return -eINVAL
		}
		if e.addr < gpuEnd && (e.addr >= commPageNest || e.addr+align(e.size, pageSize) > commPageNest) {
			p.unimplemented("shared region mapping over a permanent VM reservation", []uint64{e.addr, e.size})
			return -eNOSYS
		}
	}
	for _, e := range entries {
		p.mapSharedRegionEntry(e.f, e.addr, e.size, e.fileOff, e.prot, e.most)
	}
	return 0
}

// Pages stay lazy. The kernel's page-in rebasing happens on first touch.
func (p *Process) mapSharedRegionEntry(f fd, addr, size, fileOff uint64, prot, most uint32) {
	var backing bool
	var address uint64
	if cf, ok := f.(*cacheFile); ok {
		for _, m := range p.cache.Mappings {
			if m.File == cf.cache && m.Offset == fileOff && m.Size == size {
				backing, address = true, m.Address
				break
			}
		}
	}
	kind := "zero-fill"
	if backing {
		kind = "cache"
	}
	p.note("  map %#x size %#x off %#x prot %#x %s", addr, size, fileOff, prot, kind)
	p.unmap(addr, addr+align(size, pageSize))
	if !backing {
		// Not file backed: dyld hands over a buffer (its dynamic config) to copy in.
		r := &region{start: addr, end: addr + align(size, pageSize), name: "shared-region", deny: denied(prot)}
		r.setMaxProt(most)
		if f == nil && p.findRegion(fileOff) != nil {
			if r.data = p.read(fileOff, size); len(r.data) > 0 {
				r.kind = fileRegion
			}
		}
		p.addRegion(r)
		return
	}
	slide := addr - address
	if p.slideSet && p.slide != slide {
		stopf("inconsistent shared region slide")
	}
	p.slide, p.slideSet = slide, true
	// What each part of the cache may ever be touched as is what dyld says with it, as the
	// kernel maps it: its code may not be made to be written (EACCES, as measured:
	// tests/kernel/memory/ownprot.c).
	r := &region{start: addr, end: addr + size, kind: cacheRegion, name: "cache", deny: denied(prot)}
	r.setMaxProt(most)
	p.addRegion(r)
}

// sysSharedRegionMapLegacy is shared_region_map_and_slide_np(fd, count, mappings, slide, slide_start, slide_size),
// used by single-file shared caches (such as tvOS 14 on AppleTV5,3).
func sysSharedRegionMapLegacy(p *Process, a []uint64) int64 {
	nmappings, mappings := a[1], a[2]
	if nmappings > 4096 {
		return -eINVAL
	}
	f := p.fds[uint64(int32(a[0]))]
	if f == nil {
		return -eBADF
	}
	entries := make([]sharedRegionEntry, nmappings)
	for i := range nmappings {
		e := p.read(mappings+i*32, 32)
		entries[i] = sharedRegionEntry{
			f: f, addr: le.Uint64(e), size: le.Uint64(e[8:]), fileOff: le.Uint64(e[16:]),
			most: le.Uint32(e[24:]), prot: le.Uint32(e[28:]),
		}
	}
	return p.mapSharedRegion(entries)
}

func sysSharedRegionMap(p *Process, a []uint64) int64 {
	nfiles, files, nmappings, mappings := a[0], a[1], a[2], a[3]
	if nfiles > 1024 || nmappings > 4096 {
		return -eINVAL
	}
	var fds []uint64
	for i := uint64(0); i < nfiles; i++ {
		e := p.read(files+i*12, 12)
		for n := le.Uint32(e[4:]); n > 0 && len(fds) < 4096; n-- {
			fds = append(fds, uint64(le.Uint32(e)))
		}
	}
	entries := make([]sharedRegionEntry, nmappings)
	for i := range nmappings {
		e := p.read(mappings+i*48, 48)
		entries[i] = sharedRegionEntry{
			addr: le.Uint64(e), size: le.Uint64(e[8:]), fileOff: le.Uint64(e[16:]),
			most: le.Uint32(e[40:]), prot: le.Uint32(e[44:]),
		}
		if i < uint64(len(fds)) {
			entries[i].f = p.fds[fds[i]]
		}
	}
	return p.mapSharedRegion(entries)
}

// ---- process ----

func sysExit(p *Process, a []uint64) int64 {
	code := int(a[0] & 0xFF)
	p.exitWhole = uint32(a[0])
	if f := p.leaderDrains(); f != nil {
		t := p.current
		t.leaving, t.pipeOp = &code, &pipeOp{f: f, closing: true, flags: 1}
		p.waitTerminal(f)
		return 0
	}
	if f := p.leavesTerminal(); f != nil {
		// What it wrote to a terminal that nobody else has open waits to be read before it
		// is gone, and the process with it (see terminals.go).
		t := p.current
		t.leaving, t.pipeOp = &code, &pipeOp{f: f, closing: true}
		p.wait(waitPipe, f.tty.id, f.tty.until, result{})
		return 0
	}
	p.exitCode, p.exited = code, true
	return 0
}

func sysGetpid(p *Process, a []uint64) int64 { return int64(p.pid) }

// sysGetgroups is getgroups(room, &groups): the groups a process is in, its own first; with no
// room, how many, and with too little EINVAL (from the source). A process is in its own and no
// other but for a daemon of a user on iOS and its kin, which launchd puts in its user's groups
// (see launcher); on a Mac that is done at a login.
func sysGetgroups(p *Process, a []uint64) int64 {
	room := int32(a[0])
	if room < 0 {
		return -eINVAL
	}
	groups := p.groupList()
	switch {
	case room == 0:
	case int(room) < len(groups):
		return -eINVAL
	default:
		p.write(a[1], le32(groups...))
	}
	return int64(len(groups))
}

// groupList is every group the process is in: the one it acts as, and then the others it was
// put in.
func (p *Process) groupList() []uint32 {
	if p.listed != nil { // as they were set, the first of them the one it acts as now
		return append([]uint32{p.gid}, p.listed[1:]...)
	}
	groups := []uint32{p.gid}
	for _, g := range p.groups {
		if g != p.gid {
			groups = append(groups, g)
		}
	}
	return groups
}

// sysIssetugid is issetugid: whether the program's file raised whom the process acts as (see
// raise) or a setuid-family / setgroups call changed its credentials since exec.
func sysIssetugid(p *Process, a []uint64) int64 {
	if p.sugid {
		return 1
	}
	return 0
}

// inGroup says whether the process is in a group.
func (p *Process) inGroup(gid uint32) bool {
	return gid == p.gid || slices.Contains(p.groups, gid)
}

// A process has a user and a group it acts as (uid, gid), which is what it is held to
// everywhere, and beside each the one it really is and the one it has saved to go back to.
// They are the same unless it has set them apart, which is kept only then (others). The
// rules for setting them are the kernel's (bsd/kern/kern_prot.c), measured as a user on a Mac
// and as root in a virtual machine: anyone may act as what it really is or has saved, and
// root as anything; root that becomes another by setuid or setgid is that one wholly.
type otherIDs struct {
	ruid, svuid, rgid, svgid uint32
}

// ids are the user and the group the process really is and has saved.
func (p *Process) ids() otherIDs {
	if p.others != nil {
		return *p.others
	}
	return otherIDs{p.uid, p.uid, p.gid, p.gid}
}

// setIDs makes the process what it is to be: whom it acts as, and the others.
func (p *Process) setIDs(uid, gid uint32, o otherIDs) {
	p.uid, p.gid, p.others = uid, gid, nil
	if o != (otherIDs{uid, uid, gid, gid}) {
		p.others = &o
	}
}

// changeIDs updates process credentials for setuid-family syscalls, setting P_SUGID (issetugid)
// whenever any real, effective, or saved ID actually changes (matching XNU bsd/kern/kern_prot.c
// and macOS 27.2.1 measurements where no-op setuid(getuid()) leaves issetugid == 0).
func (p *Process) changeIDs(uid, gid uint32, o otherIDs) {
	if uid != p.uid || gid != p.gid || o != p.ids() {
		p.sugid = true
	}
	p.setIDs(uid, gid, o)
}

func sysGetuid(p *Process, a []uint64) int64  { return int64(p.ids().ruid) }
func sysGetgid(p *Process, a []uint64) int64  { return int64(p.ids().rgid) }
func sysGeteuid(p *Process, a []uint64) int64 { return int64(p.uid) }
func sysGetegid(p *Process, a []uint64) int64 { return int64(p.gid) }

func sysSetuid(p *Process, a []uint64) int64 {
	id, o := uint32(a[0]), p.ids()
	switch {
	case p.uid == 0:
		o.ruid, o.svuid = id, id
	case id != o.ruid && id != o.svuid:
		return -ePERM
	}
	p.changeIDs(id, p.gid, o)
	return 0
}

func sysSeteuid(p *Process, a []uint64) int64 {
	id, o := uint32(a[0]), p.ids()
	if p.uid != 0 && id != o.ruid && id != o.svuid {
		return -ePERM
	}
	p.changeIDs(id, p.gid, o)
	return 0
}

func sysSetgid(p *Process, a []uint64) int64 {
	id, o := uint32(a[0]), p.ids()
	switch {
	case p.uid == 0:
		o.rgid, o.svgid = id, id
	case id != o.rgid && id != o.svgid:
		return -ePERM
	}
	p.changeIDs(p.uid, id, o)
	return 0
}

func sysSetegid(p *Process, a []uint64) int64 {
	id, o := uint32(a[0]), p.ids()
	if p.uid != 0 && id != o.rgid && id != o.svgid {
		return -ePERM
	}
	p.changeIDs(p.uid, id, o)
	return 0
}

// bothIDs is the rule setreuid and setregid share: either may be what the process is, acts as
// or has saved, and root's may be anything; what it has saved becomes what it now acts as,
// unless it was named. none is -1, for one that is left as it is.
func (p *Process) bothIDs(real, acting, saved *uint32, wantReal, wantActing uint32) int64 {
	const none = ^uint32(0)
	known := func(id uint32) bool { return id == none || id == *real || id == *acting || id == *saved }
	if (!known(wantReal) || !known(wantActing)) && p.uid != 0 {
		return -ePERM
	}
	if wantActing != none {
		*acting = wantActing
	}
	if *saved != wantReal && *saved != wantActing {
		*saved = *acting
	}
	if wantReal != none {
		*real = wantReal
	}
	return 0
}

func sysSetreuid(p *Process, a []uint64) int64 {
	uid, o := p.uid, p.ids()
	if errno := p.bothIDs(&o.ruid, &uid, &o.svuid, uint32(a[0]), uint32(a[1])); errno != 0 {
		return errno
	}
	p.changeIDs(uid, p.gid, o)
	return 0
}

func sysSetregid(p *Process, a []uint64) int64 {
	gid, o := p.gid, p.ids()
	if errno := p.bothIDs(&o.rgid, &gid, &o.svgid, uint32(a[0]), uint32(a[1])); errno != 0 {
		return errno
	}
	p.changeIDs(p.uid, gid, o)
	return 0
}

// sysGetauditAddr is getaudit_addr(info, length): what the kernel's audit knows of the session a
// process is in, as much of the 48 bytes as there is said to be room for. A program a user runs
// by hand on a Mac is in the user's login session (inherited across fork/exec/setuid; measured on
// macOS 27.2.1 in tests/kernel/system/codesigned.c and tailprobe.c): the login user as auid,
// terminal port 0x3000002 with IPv4 zeros, and flags 0x6030. Its number is whichever the kernel
// came to when the user logged in; loginSession is what the first login of a freshly started
// Mac had in a virtual machine. The masks are hidden from who is not root ({~0, ~0}) and told to
// root as they are, {0, 0} on a Mac that audits nothing (tests/kernel/system/rootaudit.c, as
// root in a virtual machine). A LaunchDaemon belongs to launchd's initial system session,
// derived from /sbin/launchd's boot setaudit_addr call and XNU getaudit_addr_internal, and as
// root is told of that session by its number: ai_auid = -1, IPv4 zero terminal, ai_asid =
// auditSession (100000), and ai_flags = 1 (AU_SESSION_FLAG_IS_INITIAL). An iPhone's kernel is
// built without audit (ENOSYS).
func sysGetauditAddr(p *Process, a []uint64) int64 {
	if p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	info := p.auditRecord(p.auditSessionOf())
	if n := min(a[1], uint64(len(info))); n > 0 {
		p.write(a[0], info[:n])
	}
	return 0
}

// sysGetauid is getauid(auid) (syscall 353), as in XNU bsd/security/audit/audit_syscalls.c
// and measured on macOS 27.2.1: writes the caller's session audit UID (EFAULT on bad pointer;
// ENOSYS on embedded platforms built without audit).
func sysGetauid(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	info := p.m.auditInfoOf(p.auditSessionOf())
	if !p.writes(a[0], le32(info.auid)) {
		return -eFAULT
	}
	return 0
}

// sysSetauid is setauid(auid) (syscall 354), as in XNU bsd/security/audit/audit_syscalls.c
// and measured on macOS 27.2.1 (user): copies in the 4-byte auid first (EFAULT on bad pointer),
// then requires root (EPERM for non-root; ENOSYS on embedded platforms built without audit).
func sysSetauid(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	if !p.readableAll(a[0], 4) {
		return -eFAULT
	}
	auid := p.u32(a[0])
	if p.uid != 0 {
		return -ePERM
	}
	p.m.auditInfoOf(p.auditSessionOf()).auid = auid
	return 0
}

// sysMlock is mlock(addr, len) (syscall 203), and sysMunlock is munlock(addr, len) (syscall 204),
// as in XNU bsd/vm/vm_unix.c and measured on macOS 27.2.1: zero length is 0; address wraparound
// is EINVAL; ranges past user VA limit are ENOMEM; mlock exceeding wired limit is EPERM (non-root)
// or ENOMEM (root) while munlock is ENOMEM. Guest pages are backed in host RAM and never paged out.
// limit(diverge): Guest wiring enforces RLIMIT_MEMLOCK but does not pin host RAM. Global pressure uses the guest wired baseline and live user locks, without deduplicating shared mappings.
func sysMlock(p *Process, a []uint64) int64   { return p.memLock(a[0], a[1], true) }
func sysMunlock(p *Process, a []uint64) int64 { return p.memLock(a[0], a[1], false) }

func (p *Process) memLock(addr, size uint64, lock bool) int64 {
	if size == 0 {
		return 0
	}
	if addr+size < addr {
		return -eINVAL
	}
	base := addr & tbiMask
	if base+size < base {
		return -eINVAL
	}
	start := base &^ (pageSize - 1)
	end := align(base+size, pageSize)
	if end == 0 || end < start {
		return -eINVAL
	}
	if end > vaLimit {
		return -eNOMEM
	}
	if end-start > guestMemory {
		if lock && p.uid != 0 {
			return -ePERM
		}
		return -eNOMEM
	}
	// vm_map_wire_kernel checks the soft limit only on an entry's
	// first wire. Validate the whole request before changing counts.
	if p.forbidden(start, end, 0) != 0 {
		return -eNOMEM
	}
	if start < gpuEnd && end > commPageNest {
		p.unimplemented("mlock or munlock of a permanent VM reservation", []uint64{addr, size})
		return -eNOSYS
	}
	if lock {
		used := p.wiredBytes()
		total := uint64(pagesWired * pageSize)
		for _, q := range p.m.live() {
			total += q.wiredBytes()
		}
		ceiling := p.userWireLimit()
		for _, r := range p.overlaps(start, end) {
			if r.userWires == 65535 {
				return -eNOMEM
			}
			if r.userWires == 0 {
				add := min(end, r.end) - max(start, r.start)
				used += add
				total += add
				if used > min(ceiling, p.rlimit(rlimitMemlock)[0]) || total > ceiling {
					return -eAGAIN
				}
			}
		}
	}
	if lock || p.findRegion(start).userWires != 0 {
		p.split(start)
	}
	if lock || p.findRegion(end-1).userWires != 0 {
		p.split(end)
	}
	if lock {
		for a := start; a < end; a += pageSize {
			if !p.isMapped(a) && !p.materialize(a) {
				return -eNOMEM
			}
			delete(p.along, a/pageSize)
		}
	}
	for _, r := range p.overlaps(start, end) {
		if lock {
			r.userWires++
		} else if r.userWires != 0 {
			r.userWires--
		}
	}
	return 0
}

// kmem_set_user_wire_limits indexes wire_limit_percents by log2(RAM)
// minus 32. The 8 GiB guest uses slot 1, below the 32 GiB reserve cap.
// limit(unmeasured): XNU normal-boot wire percentages for 8 GiB. Native macOS at 128 GiB confirmed slot 5 (85%).
func (p *Process) userWireLimit() uint64 {
	if p.cache.Platform.Embedded() {
		return guestMemory * 80 / 100
	}
	return guestMemory * 73 / 100
}

func (p *Process) wiredBytes() uint64 {
	var total uint64
	for _, r := range p.regions {
		if r.userWires != 0 {
			total += r.end - r.start
		}
	}
	return total
}

// sysAuditon is auditon(command, data, length): the audit system's settings, asked for and set.
// An iPhone's kernel is built without audit (ENOSYS, from the source). On a Mac, as the kernel's
// source orders it (bsd/security/audit/audit_syscalls.c) and as measured of a user on macOS
// 27.2.1 (tests/kernel/system/userasks.c, of every command from 0 to 46):
//
//   - no length, or more than the 56 bytes of the largest thing asked by it, is EINVAL;
//   - the commands that are given something read it first (EFAULT from nowhere);
//   - a session by its number (A_GETSINFO_ADDR, 32) wants the 48 bytes of its record and no
//     other length (EINVAL), and says of the caller's own session what getaudit_addr says,
//     the masks hidden from who is not root; a session there is not is EINVAL;
//   - reading or changing the caller's session flags (A_GETSFLAGS, 39 and A_SETSFLAGS, 40)
//     takes exactly 8 bytes;
//   - every other command is root's, and a user is refused (EPERM).
//
// Root is told of a session by its number and of its own session's flags as a user is, the
// masks as they are (tests/kernel/system/rootaudit.c, as root in a virtual machine); a session
// of the system's is told its flags from the source, not measured. Root is told whether the
// kernel is auditing (A_GETCOND, 37, and the older 20) as four bytes or as eight and at no other
// length (EINVAL; tests/kernel/system/auditcond.c, as root in a virtual machine, macOS 27.2).
// Other commands as root stop.
// limit(unmeasured): changes to audit session flags through A_SETSFLAGS follow XNU's audit_session_update_check and tests/audit_session.c. Only rejected buffers and reads were measured on the host.
func sysAuditon(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	const sessionByNumber, getFlags, setFlags, condition, olderCondition, notAuditing = 32, 39, 40, 37, 20, 2
	cmd, length := int32(a[0]), int32(a[2])
	if length <= 0 || length > 56 {
		return -eINVAL
	}
	if p.uid == 0 && (cmd == condition || cmd == olderCondition) {
		// Nothing here has told the kernel to audit, which only auditd does, and so it says it
		// is not auditing (AUC_NOAUDIT), as a virtual machine's does where auditd is not run.
		switch length {
		case 4:
			p.write(a[1], le.AppendUint32(nil, notAuditing))
		case 8:
			p.write(a[1], le.AppendUint64(nil, notAuditing))
		default:
			return -eINVAL
		}
		return 0
	}
	if p.uid == 0 && cmd != sessionByNumber && cmd != getFlags && cmd != setFlags {
		p.unimplemented("auditon as root", a)
		return -eNOSYS
	}
	var given []byte
	if slices.Contains([]int32{3, 5, 7, 13, 14, 15, 21, 22, 23, 24, 25, 26, 28, 30, 31, sessionByNumber, 34, 36, 38, getFlags, setFlags, 42, 44}, cmd) {
		given = p.read(a[1], uint64(length))
	}
	switch cmd {
	case sessionByNumber, getFlags:
		if length != map[int32]int32{sessionByNumber: 48, getFlags: 8}[cmd] {
			return -eINVAL
		}
		if cmd == getFlags { // the caller's own session's
			p.write(a[1], p.auditRecord(p.auditSessionOf())[40:])
			return 0
		}
		session := le.Uint32(given[36:]) // any session there is, to anyone
		if p.m.auditInfoOf(session) == nil {
			return -eINVAL
		}
		p.write(a[1], p.auditRecord(session))
		return 0
	case setFlags:
		if length != 8 {
			return -eINVAL
		}
		session := p.m.auditInfoOf(p.auditSessionOf())
		flags := le.Uint64(given)
		if !p.canChangeAuditFlags(session.flags, flags) {
			return -eINVAL
		}
		session.flags = flags
		return 0
	}
	return -ePERM
}

// For an existing session root can change graphics, console and authentication
// flags. A member can only clear authentication. Repeating the same flags
// changes nothing and is permitted to either caller.
func (p *Process) canChangeAuditFlags(old, next uint64) bool {
	const graphic, console, authenticated = 0x10, 0x2000, 0x4000
	if p.uid == 0 {
		return (old^next)&^(graphic|console|authenticated) == 0
	}
	return next == old || next == old&^authenticated
}

// auditMask is what a process is told a session's masks are: root what they are, which is
// nothing on a Mac that audits nothing, and anyone else all of it, as measured.
func (p *Process) auditMask() uint32 {
	if p.uid == 0 {
		return 0
	}
	return ^uint32(0)
}

// auditInfo is what the audit knows of a session: the user it is of, the terminal it came by
// and its flags. The masks are each process's own.
type auditInfo struct {
	auid       uint32
	port, kind uint32
	addr       [4]uint32
	flags      uint64
}

// auditInfoOf is a session by its number: the one launchd and the system's daemons are in, the
// one the user logged in to, and those processes have made since (see sysSetauditAddr).
func (m *Machine) auditInfoOf(session uint32) *auditInfo {
	if len(m.auditSessions) == 0 {
		m.auditSessions = map[uint32]*auditInfo{
			auditSession: {auid: ^uint32(0), kind: 4, flags: 1},
			loginSession: {auid: m.user.uid, port: 0x3000002, kind: 4, flags: 0x6030},
		}
	}
	return m.auditSessions[session]
}

// newAuditSession shares XNU's automatic ASID sequence between launchd
// and setaudit_addr, skipping sessions created with explicit numbers.
func (m *Machine) newAuditSession(info auditInfo) uint32 {
	m.auditInfoOf(auditSession) // initialize the reserved sessions
	if m.auditNext == 0 {
		m.auditNext = loginSession + 1
	}
	for {
		if m.auditNext == ^uint32(0) { // audit_session_nextid wraps before AU_ASSIGN_ASID
			m.auditNext = auditSession
		}
		id := m.auditNext
		m.auditNext++
		if m.auditSessions[id] == nil {
			m.auditSessions[id] = &info
			return id
		}
	}
}

// On macOS 27.2.1 two Application services of one client each got a
// separate session with no audit user, terminal address or flags. An
// explicit false behaved like an omitted JoinExistingSession. Extensions
// also have a client but are managed separately by RunningBoard.
func (p *Process) serviceAuditSession(g Guest) {
	if g.joins {
		p.systemAudit, p.auditAsid, p.auditMasks = g.client.systemAudit, g.client.auditSessionOf(), g.client.auditMasks
	} else if g.Job != nil && g.Job.plist != nil && g.Job.plist.application && g.Job.plist.ext == nil && !p.cache.Platform.Embedded() {
		p.auditAsid = p.m.newAuditSession(auditInfo{auid: ^uint32(0), kind: 4})
	}
}

// auditRecord is a session as getaudit_addr says it to p, with the masks p is told: its own
// if the session is the one it is in and it is root, and see auditMask.
func (p *Process) auditRecord(session uint32) []byte {
	info := p.m.auditInfoOf(session)
	masks := [2]uint32{p.auditMask(), p.auditMask()}
	if p.uid == 0 && session == p.auditSessionOf() {
		masks = p.auditMasks
	}
	return append(le32(info.auid, masks[0], masks[1], info.port, info.kind, info.addr[0], info.addr[1], info.addr[2], info.addr[3], session), le64(info.flags)...)
}

// loginAudit is what the audit knows of a user's login session, as getaudit_addr says it.
func (p *Process) loginAudit() []byte { return p.auditRecord(loginSession) }

// systemAuditInfo is the same of the session launchd and the system's daemons are in.
func (p *Process) systemAuditInfo() []byte { return p.auditRecord(auditSession) }

// sysSetauditAddr is setaudit_addr(info, length): a process putting itself in an audit session,
// as loginwindow does for the user it is to log in. As the kernel's source orders it
// (bsd/security/audit/audit_syscalls.c, audit_session.c) and as measured on macOS 27.2.1 of a
// user and, in a virtual machine, of root (tests/kernel/system/setaudit.c): as much of the 48
// bytes as is said is read (EFAULT from nowhere), the rest being nothing; a terminal that is
// of neither kind is EINVAL, which no bytes at all are; and then it is root's alone (EPERM).
// A session of no number (0 or -1) is a new one of the kernel's next number, which the caller
// is told in as many bytes as it gave; one of a number nothing has is made with that number;
// and one that is there is joined, and changed to what is said: its user if it has none, its
// terminal if it has none, and of its flags those that say it has the screen, the console or
// a user who has proved who they are, anything else being EINVAL and changing nothing. What a
// session is said to be is so for all in it; the masks are the caller's alone, and a copy has
// them. A session was still there seconds after the last process in it had gone, and when the
// kernel lets one go is not known: here it stays. An iPhone's kernel is built without audit
// (ENOSYS, from the source).
func sysSetauditAddr(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	given := make([]byte, 48)
	if n := min(a[1], 48); n > 0 {
		if !p.readableAll(a[0], n) {
			return -eFAULT
		}
		copy(given, p.read(a[0], n))
	}
	w := func(i int) uint32 { return le.Uint32(given[4*i:]) }
	said := auditInfo{auid: w(0), port: w(3), kind: w(4), addr: [4]uint32{w(5), w(6), w(7), w(8)}, flags: le.Uint64(given[40:])}
	session := w(9)
	if said.kind != 4 && said.kind != 16 {
		return -eINVAL
	}
	if p.uid != 0 {
		return -ePERM
	}
	m := p.m
	if was := m.auditInfoOf(session); was != nil {
		switch {
		case was.auid != ^uint32(0) && was.auid != said.auid,
			(was.kind != 4 || was.port != 0 || was.addr[0] != 0) && (was.port != said.port || was.kind != said.kind || was.addr != said.addr),
			!p.canChangeAuditFlags(was.flags, said.flags):
			return -eINVAL
		}
		*was = said
		p.auditAsid, p.auditMasks = session, [2]uint32{w(1), w(2)}
		return 0
	}
	assigned := session == 0 || session == ^uint32(0)
	if assigned {
		session = m.newAuditSession(said)
	} else {
		m.auditSessions[session] = &said
	}
	p.auditAsid, p.auditMasks = session, [2]uint32{w(1), w(2)}
	if assigned {
		if n := min(a[1], 48); n > 0 && !p.writes(a[0], p.auditRecord(session)[:n]) {
			return -eFAULT
		}
	}
	return 0
}

// sysAcct implements acct(path) (syscall 51): EPERM for non-root (measured on macOS 27.2.1,
// XNU bsd/kern/kern_acct.c:162); root stops as unimplemented.
func sysAcct(p *Process, a []uint64) int64 {
	if p.uid != 0 {
		return -ePERM
	}
	p.unimplemented("acct as root", a)
	return -eNOSYS
}

// sysVfsPurge implements vfs_purge() (syscall 455): EPERM for non-root (measured on macOS 27.2.1,
// XNU bsd/vfs/vfs_syscalls.c:14583); root stops as unimplemented.
func sysVfsPurge(p *Process, a []uint64) int64 {
	if p.uid != 0 {
		return -ePERM
	}
	p.unimplemented("vfs_purge as root", a)
	return -eNOSYS
}

// sysQuotactl implements quotactl(path, cmd, uid, arg) (syscall 165): on iOS (!QUOTA) returns
// ENOTSUP; on macOS validates path (EFAULT/ENOENT) and returns ENOTSUP on APFS (measured on macOS 27.2.1).
func sysQuotactl(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eOPNOTSUPP
	}
	if a[0] == 0 {
		return -eFAULT
	}
	path := p.cstr(a[0])
	if _, _, errno := p.describePath("quotactl", path, true); errno != 0 {
		return errno
	}
	return -eOPNOTSUPP
}

// sysNfssvc implements nfssvc(flag, argp) (syscall 155) as measured on macOS 27.2.1 and XNU
// bsd/nfs/nfs_syscalls.c. Non-root without com.apple.private.system-nfssvc gets EPERM for all
// flags; NFSSVC_SRVSTATS (0x100) by an entitled caller or root fills zeroed struct nfsrvstats
// (488 bytes: 23 v3 RPC counts + 7 server counters + 30 common errors + 1 unknown error).
func sysNfssvc(p *Process, a []uint64) int64 {
	const (
		nfssvcNFSD      = 0x004
		nfssvcAddSock   = 0x008
		nfssvcZeroStats = 0x080
		nfssvcSrvStats  = 0x100
		nfssvcExport    = 0x200
	)
	flag := uint32(a[0])
	// XNU bsd/nfs/nfs_syscalls.c:603 checks proc_suser for NFSSVC_NFSD/ADDSOCK before MACF.
	if flag&(nfssvcNFSD|nfssvcAddSock) != 0 && p.uid != 0 {
		return -ePERM
	}
	if p.uid != 0 && !p.hasBoolEntitlement("com.apple.private.system-nfssvc") {
		return -ePERM
	}
	// Dispatch priority matches XNU bsd/nfs/nfs_syscalls.c:616-671.
	switch {
	case flag&(nfssvcAddSock|nfssvcNFSD) != 0:
		p.unimplemented("nfssvc", a)
		return -eNOSYS
	case flag&nfssvcExport != 0:
		return p.nfsExport(a)
	case flag&(nfssvcExportStats|nfssvcUserStats|nfssvcUserCount) != 0:
		return p.nfsStats(flag, a[1])
	case flag&nfssvcZeroStats != 0:
		p.unimplemented("nfssvc", a)
		return -eNOSYS
	case flag&nfssvcSrvStats != 0:
		return p.nfsStats(flag, a[1])
	default:
		return -eINVAL
	}
}

// maxLogName is MAXLOGNAME: how long the kernel keeps a login name, with the zero that ends it.
const maxLogName = 255

// sysGetlogin is getlogin(buffer, size): the name the process's session was logged in under,
// copied with the zeros after it for as much of the kernel's own buffer as there is room for.
// A program run by hand on a Mac is in its user's session, and a Mac's daemon in one named for
// the user its job runs as (see Machine.start). One run by hand as root, as sudo runs it, is in
// its user's session still and is told the user's name, as measured in a virtual machine (macOS
// 27.2) of sudo, of sudo -i and of su under it. What anything on an iPhone is in is not known here.
func sysGetlogin(p *Process, a []uint64) int64 {
	if set, ok := p.m.logins[p.sessionOf()]; ok {
		name := make([]byte, maxLogName)
		copy(name, set)
		p.write(a[0], name[:min(a[1], maxLogName)])
		return 0
	}
	if p.cache.Platform.Embedded() {
		p.unimplemented("getlogin on iOS, of a process whose session was given no name", a)
		return -eNOENT
	}
	name := make([]byte, maxLogName)
	copy(name, p.m.user.name)
	p.write(a[0], name[:min(a[1], maxLogName)])
	return 0
}

// sysSetlogin is setlogin(name), by which root names the session the process is in, for every
// process of it (tests/kernel/proc/setlogin.c, as measured as root in a virtual machine, macOS
// 27.2, and as the source has it): a user is refused; a name of more than 253 letters is
// EINVAL and the session has its first 254 all the same; one that is nowhere is EFAULT and the
// session has what was read of it. A session made by setsid has the name of the one it came from.
func sysSetlogin(p *Process, a []uint64) int64 {
	if p.uid != 0 {
		return -ePERM
	}
	var name []byte
	errno := int64(-eINVAL) // more letters than the kernel reads
	for len(name) < maxLogName-1 {
		at := a[0] + uint64(len(name))
		if !p.readableAll(at, 1) {
			errno = -eFAULT
			break
		}
		c := p.read(at, 1)[0]
		if c == 0 {
			errno = 0
			break
		}
		name = append(name, c)
	}
	if p.m.logins == nil {
		p.m.logins = map[uint32]string{}
	}
	p.m.logins[p.sessionOf()] = string(name)
	return errno
}

// XNU uses proc_limitgetcur_nofile for getdtablesize and fdalloc alike.
func sysGetdtablesize(p *Process, _ []uint64) int64 { return int64(p.fdLimit()) }

// hostUUID is the machine's identifier when its device has none (IOPlatformUUID): the same on
// every run and every machine. A Mac's is its platform UUID (see sysGethostuuid).
var hostUUID = [16]byte{0x1F, 0x5A, 0xE3, 0x70, 0x9C, 0x42, 0x4D, 0x1B, 0x8E, 0x6D, 0x49, 0x50, 0x53, 0x57, 0x52, 0x4E}

// sysGethostuuid is the machine's UUID: as xnu's gethostuuid has it (sys_generic.c, by
// IOBSDGetPlatformUUID), the platform device's IOPlatformUUID, read from its text. That is the
// device's own when it has an identity (--identity, or an iOS-family device's made-up one), so
// a program sees the same UUID here as in the I/O Registry, as on a Mac (measured: gethostuuid
// and ioreg's IOPlatformUUID agree on macOS 27.2.1).
// limit(diverge): a device with no IOPlatformUUID (a Mac run without --identity) is given hostUUID, the same for every run and machine; the kernel would wait for the property and, past the caller's timeout, fail (EWOULDBLOCK).
func sysGethostuuid(p *Process, a []uint64) int64 {
	uuid := hostUUID[:]
	if device := p.m.device(); device != nil {
		if text, ok := property(device.properties, "IOPlatformUUID"); ok {
			if u := parseUUID(string(text)); u != nil {
				uuid = u
			}
		}
	}
	p.write(a[0], uuid)
	return 0
}

// Signals are never delivered: the calls that would send one (kill, pthread_kill, a CPU fault, a
// timer) end the run instead. What a process says about signals is kept and read back as a
// kernel does, which is all a process can see of it until one arrives.

const (
	sigKill    = 9
	sigStop    = 17
	numSignals = 32
	ssDisable  = 4     // SS_DISABLE: no alternate signal stack
	minSigStk  = 32768 // MINSIGSTKSZ
	// saUser is SA_USERSPACE_MASK: the flags a process reads back. libc also passes SA_USERTRAMP,
	// which the kernel keeps to itself.
	saUser = 0x7f
)

// sigAction is a signal's disposition, as struct sigaction says it: handler, mask, flags.
type sigAction struct {
	handler uint64
	tramp   uint64 // libc's trampoline, which calls the handler and returns to the kernel
	mask    uint32
	flags   uint32
}

// sysSigaction sets and reads a signal's disposition. The kernel's argument is struct
// __sigaction, which has libc's trampoline after the handler; what it hands back is the plain
// struct sigaction.
func sysSigaction(p *Process, a []uint64) int64 {
	sig, act, old := a[0], a[1], a[2]
	if sig == 0 || sig >= numSignals || act != 0 && (sig == sigKill || sig == sigStop) {
		return -eINVAL
	}
	if old != 0 {
		was := p.sigactions[sig]
		if sig == sigChild && p.noChildWait() {
			was.flags |= saNoChildWait
		}
		p.write(old, append(le64(was.handler), le32(was.mask, was.flags)...))
	}
	if act != 0 {
		b := p.read(act, 24)
		p.sigactions[sig] = sigAction{handler: le.Uint64(b), tramp: le.Uint64(b[8:]), mask: le.Uint32(b[16:]), flags: le.Uint32(b[20:]) & saUser}
		// One that waits, for the process or for a thread, is gone when it is set to be
		// ignored, and is not taken when a handler is set again: as measured, and how timeout
		// takes back the signal it sent its own group. The source has it gone too when one
		// whose usual end is to be ignored is set back to that; the Mac measured kept it.
		if p.sigactions[sig].handler == sigIgnore {
			p.execSignals &^= 1 << (sig - 1)
			p.pending = slices.DeleteFunc(p.pending, func(w pendingSignal) bool { return w.sig == sig })
		}
	}
	return 0
}

// sysSigprocmask sets and reads the calling thread's mask of blocked signals: sigprocmask and
// pthread_sigmask alike, since Darwin keeps the mask per thread.
func sysSigprocmask(p *Process, a []uint64) int64 {
	how, set, old := a[0], a[1], a[2]
	t := p.current
	was := t.sigmask
	if set != 0 {
		mask := p.u32(set) &^ (1<<(sigKill-1) | 1<<(sigStop-1))
		switch how {
		case 1: // SIG_BLOCK
			t.sigmask |= mask
		case 2: // SIG_UNBLOCK
			t.sigmask &^= mask
		case 3: // SIG_SETMASK
			t.sigmask = mask
		default:
			return -eINVAL
		}
	}
	if old != 0 {
		p.write(old, le32(was))
	}
	return 0
}

// sysSigaltstack sets and reads the calling thread's alternate signal stack (stack_t).
func sysSigaltstack(p *Process, a []uint64) int64 {
	set, old := a[0], a[1]
	t := p.current
	if old != 0 {
		flags := uint32(ssDisable)
		if t.altstack[1] != 0 {
			flags = 0
		}
		if t.onstack {
			flags = ssOnStack
		}
		p.write(old, append(le64(t.altstack[0], t.altstack[1]), le32(flags, 0)...))
	}
	if set != 0 {
		b := p.read(set, 24)
		switch sp, size, flags := le.Uint64(b), le.Uint64(b[8:]), le.Uint32(b[16:]); {
		case flags&ssDisable != 0:
			t.altstack = [2]uint64{}
		case flags != 0:
			return -eINVAL
		case size < minSigStk:
			return -eNOMEM
		default:
			t.altstack = [2]uint64{sp, size}
		}
	}
	return 0
}

func (t *thread) selfID() uint64 { return 0x4242 + uint64(t.id) }

func sysThreadSelfid(p *Process, a []uint64) int64 { return int64(p.current.selfID()) }

// XNU randomdev.c fills up to 256 bytes from the kernel RNG and
// copies them out. Each request draws from the host cryptographic RNG.
func sysGetentropy(p *Process, a []uint64) int64 {
	if a[1] > 256 {
		return -eINVAL
	}
	out := make([]byte, a[1])
	rand.Read(out)
	p.write(a[0], out)
	return 0
}

// sysCsops is what the kernel knows of a process's code signature: its own, or that of another
// process, which is how a daemon decides what a client may ask of it. Nothing here checks a
// signature. What it says is taken at its word, as of code the kernel has found valid.
func sysCsops(p *Process, a []uint64) int64 {
	return sysCsopsWithToken(p, a, 0)
}

func sysCsopsAuditToken(p *Process, a []uint64) int64 {
	return sysCsopsWithToken(p, a, a[4])
}

func sysCsopsWithToken(p *Process, a []uint64, tokenAddr uint64) int64 {
	const csValid, csDebugged = 0x00000001, 0x10000000
	op, addr, size := a[1], a[2], a[3]
	p.note("  csops pid %d op %d size %d", a[0], op, size)
	pid := uint32(a[0])
	forSelf := pid == 0 || pid == p.pid
	// Restricted csops (including CS_OPS_SET_STATUS) check non-root non-self permission before
	// looking up pid, returning EPERM even for a nonexistent pid (XNU kern_proc.c:3576, measured).
	if op == csOpsSetStatus && !forSelf && p.uid != 0 {
		return -ePERM
	}
	about := p
	if !forSelf {
		if pid == launchdPID && op == csOpsSetStatus {
			p.unimplemented("csops CS_OPS_SET_STATUS of launchd as root", a)
			return -eNOSYS
		}
		about = p.m.process(pid)
	}
	if about == nil {
		return -eSRCH
	}
	if tokenAddr != 0 {
		tok := p.read(tokenAddr, 32)
		if le.Uint32(tok[20:24]) != about.pid || le.Uint32(tok[28:32]) != about.version {
			return -eSRCH
		}
	}
	// blob is how a string or a property list is returned: under a header of a magic number and
	// the whole length, both big-endian. A caller with too little room gets the length under a
	// magic number of zero, to come back with enough.
	blob := func(magic uint32, data []byte) int64 {
		header := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, magic), uint32(8+len(data)))
		if size < 8 {
			return -eRANGE
		}
		if size < uint64(8+len(data)) {
			p.write(addr, append(make([]byte, 4), header[4:]...)) // the length, under no magic number
			return -eRANGE
		}
		p.write(addr, append(header, data...))
		return 0
	}
	switch op {
	case csOpsStatus:
		flags, ok := about.signatureStatus()
		if !ok {
			p.unimplemented("csops status of a signature of a kind that was not measured", a)
			return -eINVAL
		}
		p.write(addr, le32(flags))
		return 0
	case csOpsCDHash: // the 20 bytes, into room for exactly as many
		// As measured on macOS 27.2.1; of iOS and its kin, whose kernel has the same code for it
		// and whose programs' signatures give it the same way, not measured.
		hash, err := hex.DecodeString(about.cdhash)
		if err != nil || len(hash) != 20 {
			break
		}
		if size != 20 {
			return -eINVAL
		}
		p.write(addr, hash)
		return 0
	case csOpsPIDOffset: // CS_OPS_PIDOFFSET (6): 8-byte active Mach-O slice offset (ignores size, as in XNU kern_proc.c and measured on macOS 27.2.1)
		if addr == 0 {
			return -eFAULT
		}
		p.write(addr, le64(about.textOff))
		return 0
	case csOpsSetStatus: // CS_OPS_SET_STATUS (9): ORs settable sticky flags into process csflags (XNU kern_proc.c, measured across all 32 bits on macOS 27.2.1)
		const settableCSFlags = 0x00703b00 // CS_HARD|CS_KILL|CS_RESTRICT|CS_ENFORCEMENT|CS_REQUIRE_LV|CS_EXEC_SET_HARD|CS_EXEC_SET_KILL|CS_EXEC_SET_ENFORCEMENT
		if size < 4 {
			return -eRANGE
		}
		if addr == 0 {
			return -eFAULT
		}
		flags, ok := about.signatureStatus()
		if !ok {
			p.unimplemented("csops CS_OPS_SET_STATUS of a signature of a kind that was not measured", a)
			return -eINVAL
		}
		if flags&csValid == 0 {
			return -eINVAL
		}
		about.extraCSFlags |= p.u32(addr) & settableCSFlags
		return 0
	case csOpsEntitlements:
		if about.entitlements == "" {
			return 0
		}
		return blob(0xFADE7171, []byte(about.entitlements))
	case csOpsEntitlementsDER:
		if about.entitlementsDER == nil && about.entitlements == "" {
			return 0 // a program with none is told nothing and no error, as of the property list: as measured of itself and of /bin/sleep
		}
		if about.entitlementsDER == nil {
			return -eNOENT
		}
		return blob(0xFADE7172, about.entitlementsDER)
	case csOpsBlob: // the signature as the file has it, all its load command says, padding too
		// As measured on macOS 27.2 of a program's own, /bin/sleep's and launchd's, against
		// their files.
		flags, ok := about.signatureStatus()
		if !ok {
			p.unimplemented("csops CS_OPS_BLOB of a signature of a kind that was not measured", a)
			return -eINVAL
		}
		if flags&(csValid|csDebugged) == 0 {
			return -eINVAL
		}
		if size < 8 {
			return -eRANGE
		}
		if about.signature == nil {
			p.unimplemented("csops CS_OPS_BLOB of a process whose signature was not read", a)
			return -eINVAL
		}
		if size < uint64(len(about.signature)) {
			p.write(addr, binary.BigEndian.AppendUint32(make([]byte, 4), uint32(len(about.signature))))
			return -eRANGE
		}
		p.write(addr, about.signature)
		return 0
	case csOpsIdentity:
		if about.identity == "" {
			return -eNOENT
		}
		return blob(0, str(about.identity))
	case csOpsTeamID: // none, of a program signed by no team: the system's own and one signed by nobody
		// As measured on macOS 27.2.1; of iOS and its kin, whose kernel has the same code for it
		// (bsd/kern/kern_proc.c), not measured.
		if !about.signed || about.team != "" {
			break
		}
		if size < 8 {
			return -eRANGE
		}
		return -eNOENT
	case csOpsValidationCategory: // what vouches for the signature, written whatever room is said to be there
		if p.cache.Platform.Embedded() {
			break
		}
		if _, ok := about.signatureStatus(); !ok {
			break
		}
		category := uint32(10) // nothing does: it is signed by nobody, on this machine
		if about.platform {
			category = 1 // the system's own
		}
		p.write(addr, le32(category))
		return 0
	}
	p.unimplemented(fmt.Sprintf("csops operation %d", op), a)
	return -eINVAL
}

const (
	csOpsStatus             = 0
	csOpsCDHash             = 5
	csOpsPIDOffset          = 6  // off_t byte offset of active Mach-O slice
	csOpsEntitlements       = 7  // as a property list
	csOpsSetStatus          = 9  // sticky subset of csflags
	csOpsBlob               = 10 // the signature itself
	csOpsIdentity           = 11 // the name the code was signed under
	csOpsTeamID             = 14
	csOpsEntitlementsDER    = 16 // as DER, which is what Security reads
	csOpsValidationCategory = 17
)

// getTaskAllow finds the entitlement that lets a debugger have the task, set to true.
var getTaskAllow = regexp.MustCompile(`get-task-allow</key>\s*<true/>`)

// signatureStatus is what the kernel says of a process's code signature (csops, CS_OPS_STATUS),
// as a Mac of macOS 27.2.1 with its protections on says it of a program a user starts
// (tests/kernel/system/codesigned.c). Of every one: that it has a signature and is valid, that
// it is ended should it stop being so, and that no helper it was loaded by was untrusted.
//
// Of one of the system's own: that it is, that it is restricted and under the hardened runtime
// whether or not it was signed for it, and that pages that are not valid are not loaded. Those
// are the bits all 1,001 programs of /bin, /usr/bin, /usr/sbin and /usr/libexec had, each
// started and asked of. One of the system's own is what its signature says is of the platform, or
// what Apple signed as its own with no word of that, for no team (tbtdiagnose, assetutil, cryptexd
// and a few more, which a Mac says the same of: its list of the system's programs has them). The rest differ from one to the next by rules that are AMFI's and in no
// source (enforcement and library validation, which the shells and interpreters lack; validated
// entitlements; the entitlements that are flags; a bit launchd's daemons have), and are left out.
//
// Of one signed by nobody: that the linker signed it, where it did, the hardened runtime if it
// was signed for it, and the entitlement to be debugged. That it is signed by nobody (CS_ADHOC)
// is not said. A team's signature, the other flags a signature may ask for and the other
// entitlements that are flags were not measured. Of iOS nothing was: there every program is said
// to be valid, signed by nobody and debuggable, as before.
func (p *Process) signatureStatus() (uint32, bool) {
	const (
		valid, adhoc, taskAllow, forcedLV, hard, kill, restrict, enforcement = 0x1, 0x2, 0x4, 0x10, 0x100, 0x200, 0x800, 0x1000
		runtime, linkerSigned, trustedHelpers, platformBinary, signed        = 0x10000, 0x20000, 0x02000000, 0x04000000, 0x20000000
		hardened                                                             = runtime | enforcement | hard | forcedLV
	)
	if p.cache.Platform.Embedded() {
		return signed | valid | adhoc | taskAllow | p.extraCSFlags, true
	}
	if !p.signed {
		return 0, false
	}
	flags := uint32(signed | trustedHelpers | kill | valid)
	if p.platform || p.signedFlags&adhoc == 0 && p.team == "" {
		return flags | platformBinary | runtime | restrict | hard | p.extraCSFlags, true
	}
	for _, own := range []string{"com.apple.rootless.install", "com.apple.private.rootless.datavault.controller", "com.apple.rootless.restricted-nvram-variables"} {
		if strings.Contains(p.entitlements, own) {
			return 0, false
		}
	}
	if p.signedFlags&^(adhoc|runtime|linkerSigned) != 0 || p.signedFlags&adhoc == 0 || p.team != "" {
		return 0, false
	}
	flags |= p.signedFlags & linkerSigned
	if p.signedFlags&runtime != 0 {
		flags |= hardened
	}
	if getTaskAllow.MatchString(p.entitlements) {
		flags |= taskAllow
	}
	return flags | p.extraCSFlags, true
}

const ptDenyAttach = 31

// sysPtrace lets a guest refuse a debugger (PT_DENY_ATTACH), which Apple's daemons do before
// anything else: there is none. No other request has a process to act on.
func sysPtrace(p *Process, a []uint64) int64 {
	if a[0] == ptDenyAttach {
		return 0
	}
	return -eINVAL
}

// ignoresPermissions says whether the process, or the thread asking, has set IGNORE_PERMISSIONS:
// the kernel then lets a file's owner past its mode and past a denial of its list.
func (p *Process) ignoresPermissions() bool {
	if p.iopolicies[[2]uint32{0, 7}] == 1 {
		return true
	}
	return p.current != nil && p.iopolicies[[2]uint32{1<<16 | uint32(p.current.port), 7}] == 1
}

// XNU kern_resource.c has separate scope, entitlement and value checks
// per VFS policy. Their order is observable (tests/kernel/proc/iopolvfs.c).
func sysIopolicysys(p *Process, a []uint64) int64 {
	const get, set = 1, 2
	if !p.readableAll(a[1], 12) {
		return -eFAULT
	}
	b := p.read(a[1], 12)
	scope, kind, policy := le.Uint32(b), le.Uint32(b[4:]), le.Uint32(b[8:])
	p.note("  iopolicysys cmd %d scope %d type %d policy %d", a[0], scope, kind, policy)
	if scope > 2 || scope == 2 && kind != 0 || kind > 15 {
		return -eINVAL
	}
	switch kind {
	case 1, 4, 5, 6, 9, 10, 11, 12:
		if scope != 0 {
			return -eINVAL
		}
	}
	key := [2]uint32{scope, kind}
	if scope == 1 {
		key[0] = 1<<16 | uint32(p.current.port)
	}
	switch a[0] {
	case get:
		value, configured := p.iopolicies[key]
		if kind == 3 && scope == 0 && !configured {
			// The native command inherits materialization enabled. Resetting
			// the process policy explicitly instead selects OFF.
			value = 2
		}
		if kind == 8 && value == 2 { // thread override reads as off
			value = 0
		}
		le.PutUint32(b[8:], value)
		if !p.writes(a[1], b) {
			return -eFAULT
		}
		return 0
	case set:
	default:
		return -eINVAL
	}

	switch kind {
	case 1, 4, 6: // HFS case sensitivity, statfs data volume, content protection
		if policy > 1 && !(kind == 6 && policy == 2) {
			return -eINVAL
		}
		if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.iopol.case_sensitivity") {
			return -ePERM
		}
		if policy != 0 {
			p.unimplemented("privileged VFS policy changing case, volume visibility or content protection", a)
			return -eNOSYS
		}
	case 2: // ATIME_UPDATES
		if policy > 1 {
			return -eINVAL
		}
		if policy == 1 {
			p.unimplemented("iopolicysys of a policy that changes what files show (access times)", a)
			return -eNOSYS
		}
	case 3: // MATERIALIZE_DATALESS_FILES
		if policy > 2 {
			return -eINVAL
		}
		if scope == 0 && policy == 0 {
			policy = 1
		}
	case 5: // TRIGGER_RESOLVE
		if policy > 1 {
			return -eINVAL
		}
	case 7: // IGNORE_PERMISSIONS
		if !p.hasEntitlementAny("com.apple.private.vfs.authorized-access") {
			return -ePERM
		}
		// limit(unmeasured): XNU leaves IGNORE_PERMISSIONS unchanged for other values. The private entitlement is unavailable to native probes.
		if policy > 1 {
			return 0
		}
	case 8: // SKIP_MTIME_UPDATE
		if policy > 2 {
			return -eINVAL
		}
		if !p.hasEntitlementAny("com.apple.private.vfs.skip-mtime-updates") {
			return -ePERM
		}
		if scope == 0 && policy == 2 {
			return -eINVAL
		}
		// limit(diverge): SKIP_MTIME_UPDATE still leaves modification times under host filesystem control.
	case 9: // ALLOW_LOW_SPACE_WRITES
		// limit(diverge): Low-space and reserve access policies are recorded, but host free-space allocation still applies.
		if !p.hasEntitlementAny("com.apple.private.vfs.allow-low-space-writes") {
			return -ePERM
		}
		if policy > 1 {
			return 0
		}
	case 10: // DISALLOW_RW_FOR_O_EVTONLY
		if !p.hasEntitlementAny("com.apple.private.vfs.disallow-rw-for-o-evtonly") {
			return -ePERM
		}
		if policy != 1 {
			return -eINVAL
		}
		p.unimplemented("enforcing the entitled O_EVTONLY read/write restriction", a)
		return -eNOSYS
	case 11, 12: // ALTLINK and NOCACHE_WRITE_FS_BLKSIZE can only be enabled.
		// limit(diverge): ALTLINK and uncached write block size are readable but do not change host filesystem behavior.
		if policy != 1 {
			return -eINVAL
		}
	case 13: // SUPPORT_LONG_PATHS
		if policy > 1 {
			return -eINVAL
		}
		if !p.hasEntitlementAny("com.apple.private.vfs.support-long-paths") {
			return -ePERM
		}
	case 14: // ENTITLED_RESERVE_ACCESS
		if !p.hasEntitlementAny("com.apple.private.vfs.entitled-reserve-access") {
			return -ePERM
		}
		if policy > 1 {
			return -eINVAL
		}
	case 15: // newer than public XNU
		if policy <= 3 {
			return -eINVAL
		}
		p.unimplemented("iopolicysys type 15 with an unmeasured policy", a)
		return -eNOSYS
	}
	if p.iopolicies == nil {
		p.iopolicies = map[[2]uint32]uint32{}
	}
	p.iopolicies[key] = policy
	return 0
}

// sysMemorystatusGetLevel is the percentage of memory free, as kern.memorystatus_level says.
func sysMemorystatusGetLevel(p *Process, a []uint64) int64 {
	level, _ := p.sysctlValue("kern.memorystatus_level")
	p.write(a[0], le32(uint32(level.(uint64))))
	return 0
}

const (
	prioDarwinThread  = 3
	prioDarwinProcess = 4
	prioDarwinGPU     = 5 // PRIO_DARWIN_GPU (<sys/resource_private.h>, as are those below)
	prioDarwinRole    = 6 // PRIO_DARWIN_ROLE
	prioDarwinGame    = 7 // PRIO_DARWIN_GAME_MODE
	prioDarwinCarPlay = 8 // PRIO_DARWIN_CARPLAY_MODE
	prioDarwinBG      = 0x1000
)

// darwinMode is PRIO_DARWIN_GPU (5), whether a process may use the GPU, and
// PRIO_DARWIN_GAME_MODE (7) and PRIO_DARWIN_CARPLAY_MODE (8), whether it is in those modes, which
// the program that manages processes sets of each it takes up, each behind an entitlement of its
// own. As XNU bsd/kern/kern_resource.c orders them (getpriority:300, setpriority:574,
// proc_set_gpurole:735 and after) and as measured of a user's program on macOS 27.3
// (tests/kernel/proc/darwinkinds.c): setting the GPU of who 0 is EINVAL, before anything else; a
// process that is not there is ESRCH; then one without the entitlement may set none (EPERM) and,
// unless root, ask none (EPERM), of itself, another of its user or launchd alike. What the
// entitled and root are told stops: the modes are the scheduler's and the GPU's, which are not here.
func (p *Process) darwinMode(a []uint64, set bool) int64 {
	which, who := a[0], uint32(a[1])
	if set && which == prioDarwinGPU && who == 0 {
		return -eINVAL
	}
	if who != 0 && who != launchdPID && p.m.process(who) == nil {
		return -eSRCH
	}
	entitlement := map[uint64]string{
		prioDarwinGPU:     "com.apple.private.set-gpu-role",
		prioDarwinGame:    "com.apple.private.set-game-mode",
		prioDarwinCarPlay: "com.apple.private.set-carplay-mode",
	}[which]
	if !p.hasEntitlementAny(entitlement) && (set || p.uid != 0) {
		// limit(unmeasured): root without the entitlement is refused a set as the source has it; measured only of a user.
		return -ePERM
	}
	p.unimplemented("getpriority or setpriority of PRIO_DARWIN_GPU, _GAME_MODE or _CARPLAY_MODE by root or the entitled", a)
	return -eNOSYS
}

// darwinPriorityTarget resolves the target process for PRIO_DARWIN_PROCESS (which == 4),
// returning (process, errno). Matches XNU bsd/kern/kern_resource.c:1199-1235 (including ruid
// exemptions) and macOS 27.2.1 measurements.
func (p *Process) darwinPriorityTarget(who uint64, a []uint64) (*Process, int64) {
	if who == 0 || uint32(who) == p.pid {
		return p, 0
	}
	about := p.m.process(uint32(who))
	if about == nil && uint32(who) != launchdPID {
		return nil, -eSRCH
	}
	o := p.ids()
	if p.uid != 0 && o.ruid != 0 && (about == nil || (about.uid != p.uid && about.uid != o.ruid)) {
		return nil, -ePERM
	}
	if about == nil {
		p.unimplemented("PRIO_DARWIN_PROCESS of launchd as root", a)
		return nil, -eNOSYS
	}
	return about, 0
}

// Priorities are a process's nice value, by PRIO_PROCESS, PRIO_PGRP or PRIO_USER of a pid,
// group or user, plus Darwin's PRIO_DARWIN_THREAD (3) and PRIO_DARWIN_PROCESS (4)
// background flags (PRIO_DARWIN_BG = 0x1000, PRIO_DARWIN_NONUI = 0x1001 ignored on PROCESS)
// as in XNU bsd/kern/kern_resource.c and measured on macOS 27.2.1. A user may raise its nice
// value but not lower it again.
//
// PRIO_DARWIN_ROLE (6) is the role a process has before the user, which the program that
// manages processes sets of each app it takes up. As the source orders it and as measured on
// macOS 27.2.1 of a user and of root (tests/kernel/system/darwinrole.c): a process that is not
// there is ESRCH; another user's is not a user's to ask of or to set (EPERM), and is root's; a
// role is set only of what was started as an app, with a face or with none (ENOTSUP of every
// other kind, whatever the role), and is one of 0 to 7 (EINVAL); what is set is what is then
// said, by itself and by another, and a process that is no app says 0. A copy and a program
// started begin at 0 again, and what a process becomes keeps its role. A sandbox that allows
// what it does not name changes none of it, whichever of the operations on processes it
// denies, as measured; the source asks the sandbox of a process that asks of another, and
// which profile would refuse it is not known. The role of a
// process whose kind is not known stops. What a role does to a process is the scheduler's,
// which is not here. Kinds 5, 7 and 8 are darwinMode's; other Darwin kinds stop.
func (p *Process) darwinRole(a []uint64, set bool) int64 {
	about := p
	if who := uint32(a[1]); who != 0 && who != p.pid {
		about = p.m.process(who)
		if about == nil && who != launchdPID {
			return -eSRCH
		}
		o := p.ids()
		if p.uid != 0 && o.ruid != 0 && (about == nil || (about.uid != p.uid && about.uid != o.ruid)) {
			return -ePERM
		}
		if about == nil {
			if set {
				return -eNOTSUP // as measured of root: the first process is no app
			}
			return 0
		}
	}
	if !set {
		return int64(about.role)
	}
	if about.kindUnknown != "" {
		p.unimplemented("setpriority of the role of "+about.kindUnknown, a)
		return -eNOSYS
	}
	if about.kind != 0x100 && about.kind != 0x200 {
		return -eNOTSUP
	}
	if role := int32(a[2]); role < 0 || role > 7 {
		return -eINVAL
	}
	about.role = int32(a[2])
	return 0
}

// nicePriority follows XNU kern_resource.c (getpriority, setpriority and donice).
// Read the lowest nice value. On a set, visit every target even after an error
// and return the last result. See tests/kernel/proc/nice.c on macOS 27.2.1.
func (p *Process) nicePriority(a []uint64, set bool) int64 {
	which, who := a[0], uint32(a[1])
	switch which {
	case 0: // PRIO_PROCESS
		if who == 0 {
			who = p.pid
		}
	case 1: // PRIO_PGRP
		if who == 0 {
			who = p.group()
		}
	case 2: // PRIO_USER
		if who == 0 {
			who = p.uid
		}
	default:
		p.unimplemented("getpriority or setpriority of a Darwin kind", a)
		return -eNOSYS
	}

	const minNice, maxNice = -20, 20
	low, errno := int64(maxNice+1), int64(-eSRCH)
	visit := func(uid uint32, nice *int64) {
		if !set {
			low = min(low, *nice)
			errno = 0
			return
		}
		n := min(max(int64(int32(a[2])), minNice), maxNice)
		ruid := p.ids().ruid
		switch {
		case p.uid != 0 && ruid != 0 && uid != p.uid && uid != ruid:
			errno = -ePERM
		case n < *nice && p.uid != 0:
			errno = -eACCES
		default:
			*nice, errno = n, 0
		}
	}

	// XNU inserts members at the head of pg_members. Each donice is
	// independent, but the oldest membership determines the final error.
	var oldest *Process
	for _, q := range slices.Backward(p.m.procs) {
		if q.exited && !(which == 1 && !set && q.unwaited()) {
			continue
		}
		if which == 0 && who == q.pid || which == 1 && who == q.group() || which == 2 && who == q.uid {
			if which == 1 && set && (oldest == nil || q.groupOrder <= oldest.groupOrder) {
				if oldest != nil {
					visit(oldest.uid, &oldest.nice)
				}
				oldest = q
				continue
			}
			visit(q.uid, &q.nice)
		}
	}
	if oldest != nil {
		visit(oldest.uid, &oldest.nice)
	}
	if which != 2 && who == launchdPID || which == 2 && who == 0 {
		visit(0, &p.m.launchdNice)
	}
	if set || errno != 0 {
		return errno
	}
	return int64(uint32(low))
}

func sysGetpriority(p *Process, a []uint64) int64 {
	if int32(a[1]) < 0 {
		return -eINVAL
	}
	switch a[0] {
	case prioDarwinRole:
		return p.darwinRole(a, false)
	case prioDarwinGPU, prioDarwinGame, prioDarwinCarPlay:
		return p.darwinMode(a, false)
	case prioDarwinThread:
		if a[1] != 0 {
			return -eINVAL
		}
		if p.current.darwinBG {
			return 1
		}
		return 0
	case prioDarwinProcess:
		about, errno := p.darwinPriorityTarget(a[1], a)
		if errno != 0 {
			return errno
		}
		// XNU kern_resource.c:1206-1208 reads TASK_POLICY_INTERNAL (if self) or
		// TASK_POLICY_EXTERNAL (if target != self) from current_task() (measured on macOS 27.2.1).
		if about == p {
			if p.darwinBG {
				return 1
			}
			return 0
		}
		if p.darwinBGExt {
			return 1
		}
		return 0
	}
	return p.nicePriority(a, false)
}

func sysSetpriority(p *Process, a []uint64) int64 {
	if int32(a[1]) < 0 {
		return -eINVAL
	}
	const prioDarwinNonUI = 0x1001
	switch a[0] {
	case prioDarwinRole:
		return p.darwinRole(a, true)
	case prioDarwinGPU, prioDarwinGame, prioDarwinCarPlay:
		return p.darwinMode(a, true)
	case prioDarwinThread:
		if a[1] != 0 {
			return -eINVAL
		}
		p.current.darwinBG = int32(a[2]) == prioDarwinBG
		return 0
	case prioDarwinProcess:
		about, errno := p.darwinPriorityTarget(a[1], a)
		if errno != 0 {
			return errno
		}
		if int32(a[2]) == prioDarwinNonUI {
			return 0 // ignored for compatibility (XNU kern_resource.c:1250-1252, measured on macOS 27.2.1)
		}
		enable := int32(a[2]) == prioDarwinBG
		if about == p {
			about.darwinBG = enable
		} else {
			about.darwinBGExt = enable
		}
		return 0
	}
	return p.nicePriority(a, true)
}

const (
	rlimInfinity  = 1<<63 - 1
	rlimitStack   = 3
	rlimitMemlock = 6
	rlimitNproc   = 7
	rlimitNofile  = 8
	rlimitCount   = 9      // RLIM_NLIMITS
	rlimitPOSIX   = 0x1000 // _RLIMIT_POSIX_FLAG: refuse, rather than clamp, a soft limit too high
)

// rlimit is a resource's {soft, hard} limit: what setrlimit made it, or what a process launchd
// starts on a Mac or an iPhone has. XNU bsd_init.c starts RLIMIT_NPROC at
// maxprocperuid with a hard limit of maxproc.
func (p *Process) rlimit(resource uint64) [2]uint64 {
	if l, ok := p.rlimits[resource]; ok {
		return l
	}
	switch resource {
	case 4: // RLIMIT_CORE: no core files
		return [2]uint64{0, rlimInfinity}
	case rlimitStack: // 8 MB and 64 MB, less a guard page
		return [2]uint64{8<<20 - pageSize, 64<<20 - pageSize}
	case rlimitNproc:
		return [2]uint64{maxProcPerUID, maxProc}
	case rlimitNofile:
		return [2]uint64{256, rlimInfinity}
	}
	return [2]uint64{rlimInfinity, rlimInfinity}
}

func sysGetrlimit(p *Process, a []uint64) int64 {
	resource := a[0] &^ rlimitPOSIX
	if resource >= rlimitCount {
		return -eINVAL
	}
	l := p.rlimit(resource)
	p.write(a[1], le64(l[0], l[1]))
	return 0
}

// sysSetrlimit changes a limit as the kernel lets a process: a soft limit no higher than the
// hard one, and a hard one raised only by root. The descriptors' limit is kept to (see
// fdLimit); the stack's applies to a process yet to start, which none is here.
func sysSetrlimit(p *Process, a []uint64) int64 {
	resource := a[0] &^ rlimitPOSIX
	if resource >= rlimitCount {
		return -eINVAL
	}
	b := p.read(a[1], 16)
	soft, hard := le.Uint64(b), le.Uint64(b[8:])
	if soft > hard {
		return -eINVAL
	}
	if hard > p.rlimit(resource)[1] && p.uid != 0 {
		return -ePERM
	}
	if resource == rlimitNproc {
		ceiling := uint64(maxProcPerUID)
		if p.uid == 0 {
			ceiling = maxProc
		}
		soft, hard = min(soft, ceiling), min(hard, ceiling)
	}
	if (resource == 2 || resource == 5) && soft < rlimInfinity { // RLIMIT_DATA, RLIMIT_RSS
		// A Mac refuses these a size up to 6 GB (EINVAL) and takes 1 TB, as measured, by a
		// rule that was not found, and that may be the machine's own.
		p.unimplemented("setrlimit of how much memory a process may have, to a size", a)
		return -eNOSYS
	}
	if p.rlimits == nil {
		p.rlimits = map[uint64][2]uint64{}
	}
	p.rlimits[resource] = [2]uint64{soft, hard}
	if resource == 0 { // RLIMIT_CPU
		p.limitCPU(soft)
	}
	return 0
}

func sysGettimeofday(p *Process, a []uint64) int64 {
	now, boot, ticks := p.m.clock.wallBootTicks()
	p.tellBoot(boot)
	if a[0] != 0 {
		p.write(a[0], le64(uint64(now.Unix()), uint64(now.Nanosecond()/1000)))
	}
	if a[2] != 0 {
		p.write(a[2], le64(ticks))
	}
	return 0
}

// sysSettimeofday (122) and sysAdjtime (140): on macOS, XNU checks suser() or the
// com.apple.private.settime entitlement before copyin (measured EPERM even on NULL/bad pointers
// for non-root on macOS 27.2.1). On embedded platforms settimeofday has no root check. Calls
// that would modify the system clock stop as unimplemented.
func sysSettimeofday(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		p.unimplemented("settimeofday on embedded platform", a)
		return -eNOSYS
	}
	if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.settime") {
		return -ePERM
	}
	p.unimplemented("settimeofday as root or entitled", a)
	return -eNOSYS
}

func sysAdjtime(p *Process, a []uint64) int64 {
	if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.settime") {
		return -ePERM
	}
	p.unimplemented("adjtime as root or entitled", a)
	return -eNOSYS
}

// sysNtpGettime is ntp_gettime(struct ntptimeval *ntvp) (syscall 528), as measured on macOS 27.2.1.
// Writes the 48-byte struct ntptimeval (timespec at +0, maxerror +16, esterror +24, tai +32,
// time_state +40) and returns TIME_OK (0).
// limit(diverge): ntp_gettime reports fixed 500ms maxerror/esterror and TIME_OK rather than growing drift or TIME_ERROR on an unsynced clock.
func sysNtpGettime(p *Process, a []uint64) int64 {
	if a[0] == 0 {
		return -eFAULT
	}
	now := p.m.clock.wall()
	buf := make([]byte, 48)
	le.PutUint64(buf[0:], uint64(now.Unix()))
	le.PutUint64(buf[8:], uint64(now.Nanosecond()))
	le.PutUint64(buf[16:], 500000) // maxerror (usec)
	le.PutUint64(buf[24:], 500000) // esterror (usec)
	// tai (+32) = 0, time_state (+40) = TIME_OK (0)
	p.write(a[0], buf)
	return 0
}

// sysNtpAdjtime is ntp_adjtime(struct timex *tp) (syscall 527), as measured on macOS 27.2.1.
// modes == 0 is a read-only query of the 136-byte struct timex; modes != 0 requires root or
// com.apple.private.settime (EPERM otherwise, stops as unimplemented when permitted).
// limit(diverge): ntp_adjtime(modes=0) reports a fixed snapshot (500ms error bounds, STA_NANO, TIME_OK) rather than live NTP discipline state.
func sysNtpAdjtime(p *Process, a []uint64) int64 {
	if a[0] == 0 {
		return -eFAULT
	}
	raw := p.read(a[0], 136)
	modes := le.Uint32(raw[0:])
	if modes != 0 {
		if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.settime") {
			return -ePERM
		}
		p.unimplemented("ntp_adjtime with modes != 0 as root or entitled", a)
		return -eNOSYS
	}
	buf := make([]byte, 136)
	le.PutUint64(buf[24:], 500000)   // maxerror
	le.PutUint64(buf[32:], 500000)   // esterror
	le.PutUint32(buf[40:], 0x2000)   // STA_NANO
	le.PutUint64(buf[56:], 1)        // precision
	le.PutUint64(buf[64:], 32768000) // tolerance (500 ppm)
	p.write(a[0], buf)
	return 0
}

// sysSetprivexec is setprivexec(int flag) (syscall 152): toggles the per-process p_debugger flag
// and returns the previous value (0 or 1), as measured on macOS 27.2.1.
func sysSetprivexec(p *Process, a []uint64) int64 {
	var old int64
	if p.privexec {
		old = 1
	}
	p.privexec = int32(a[0]) != 0
	return old
}

func (p *Process) pidExists(pid uint32) bool {
	return pid == launchdPID || p.m.process(pid) != nil
}

// sysPidSuspend (433), sysPidResume (434), sysPidShutdownSockets (436), as XNU
// bsd/kern/kern_proc.c:6190, 6420 and 6700 check them: pid 0 is EPERM for suspend and resume
// (measured on macOS 27.2.1), while pid_shutdown_sockets has no such case and finds pid 0, the
// kernel's process; a missing pid is ESRCH; a caller that is neither root nor entitled with
// PROCESS_RESUME_SUSPEND_ENTITLEMENT (bsd/sys/proc.h:621) is EPERM, itself as target included
// (measured: the MAC policy refuses it after task_for_pid_posix_check passes). Root or entitled
// calls stop as unimplemented.
func (p *Process) pidControlAuth(call string, pid uint32, a []uint64) int64 {
	if pid == 0 && call != "pid_shutdown_sockets" {
		return -ePERM
	}
	if pid != 0 && !p.pidExists(pid) {
		return -eSRCH
	}
	if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.process.suspend-resume.any") {
		return -ePERM
	}
	p.unimplemented(call+" as root or entitled", a)
	return -eNOSYS
}

func sysPidSuspend(p *Process, a []uint64) int64 {
	return p.pidControlAuth("pid_suspend", uint32(a[0]), a)
}

func sysPidResume(p *Process, a []uint64) int64 {
	return p.pidControlAuth("pid_resume", uint32(a[0]), a)
}

func sysPidShutdownSockets(p *Process, a []uint64) int64 {
	level := int32(a[1])
	if level != 1 && level != 2 { // SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC / _ALL
		return -eINVAL
	}
	return p.pidControlAuth("pid_shutdown_sockets", uint32(a[0]), a)
}

// sysMacSyscall answers the __mac_syscall calls guests make as a Mac's kernel answers them for a
// process that is not sandboxed, as tests/kernel/system/macsyscall.c measures: AMFI's dyld policy, sandbox
// checks, which allow everything, the sandbox's queries of a process, which find nothing and
// expect no container, and quarantine, which it takes. A profile currently governs only unstarted
// Mach service check-in (see limits.md). Anything not measured stops.
func sysMacSyscall(p *Process, a []uint64) int64 {
	policy := p.cstr(a[0])
	name := policy + " " + strconv.Itoa(int(uint32(a[1]))) // the policy and its call
	p.note("  mac_syscall %s", name)
	// iOS kernelcaches do not ship the Quarantine MAC policy (verified on iOS 27.2.1); XNU
	// security/mac_base.c:1584 returns ENOPOLICY (103) when no policy matches.
	if policy == "Quarantine" && p.cache.Platform.Embedded() {
		return -eNOPOLICY
	}
	if n := uint32(a[1]); policy == "Sandbox" && n != 0 && !p.cache.Platform.Embedded() && n == p.sandboxBastionCall() {
		return p.sandboxBastion(a)
	}
	if n := uint32(a[1]); policy == "Sandbox" && n != 0 && !p.cache.Platform.Embedded() {
		switch byPath, byFD := p.protectedVolumeCalls(); n {
		case byPath:
			return p.protectedVolume(a, false)
		case byFD:
			return p.protectedVolume(a, true)
		}
	}
	switch name {
	case "AMFI 90":
		// amfi_check_dyld_policy_self, {flags in, &flags out}: what dyld may do for the process.
		// As measured on macOS 27.2.1, and of programs raised by their files in a virtual
		// machine (macOS 27.2, whose own answers have 0x200 besides): all of it (0x1df) to one
		// that says the first flag, and to one that says neither of the first two and was not
		// raised; and no more than 0x140, with which dyld drops what the environment asks of
		// it, to one that says the second without the first, or says neither and was raised.
		// Other flags were not measured.
		in, out := p.u64(a[2]), uint64(0x1df)
		switch {
		case in > 3:
			p.unimplemented(fmt.Sprintf("AMFI 90 (the policy for dyld) with the flags %#x", in), a)
			return -eNOSYS
		case in&1 == 0 && (in&2 != 0 || p.sugid):
			out = 0x140
		}
		p.write(p.u64(a[2]+8), le64(out))
		return 0
	case "AMFI 96": // amfi_interface_query_bootarg_state: writes uint64_t boot-arg override mask (0 on default boot-args, EFAULT on NULL; measured on macOS 27.2.1)
		if a[2] == 0 {
			return -eFAULT
		}
		p.write(a[2], le64(0))
		return 0
	case "AMFI 95":
		return p.amfiTrusted(a)
	case "Sandbox 51":
		return p.sandboxProfileName(a)
	case "Sandbox 75":
		return p.sandboxContainer(75, a)
	case "Sandbox 76":
		return p.sandboxContainer(76, a)
	case "Sandbox 77":
		return p.sandboxContainer(77, a)
	case "AMFI 102": // LWCR evaluation against audit_token_t (see amfi.go)
		return p.amfiEvalLWCR(a)
	case "Sandbox 0": // {compiled bytes, length, ...}, see tests/kernel/system/macsyscall.c
		// limit(diverge): Profile application lacks full validation and confines only unstarted Mach service check-in.
		addr, size := p.u64(a[2]), p.u64(a[2]+8)
		if size > 16<<20 {
			p.unimplemented("a compiled sandbox profile larger than 16 MiB", a)
			return -eNOSYS
		}
		if !p.readableAll(addr, size) {
			return -eFAULT
		}
		p.confine(sandboxProfile{Data: p.read(addr, size)})
		return 0
	case "Sandbox 5":
		return p.sandboxIssue(a)
	case "Sandbox 6":
		return p.sandboxConsume(a)
	case "Sandbox 7":
		return p.sandboxRelease(a)
	case "Sandbox 2":
		return p.sandboxCheck(a)
	case "Sandbox 21":
		if p.cache.Platform.Embedded() { // not measured on iOS
			break
		}
		return p.sandboxCheckBulk(a)
	case "Sandbox 3":
		if p.cache.Platform.Embedded() {
			break
		}
		return p.sandboxNoteCall(a)
	case "Sandbox 4":
		return p.sandboxQuery(a)
	case "Sandbox 12":
		return p.sandboxPassthrough(a)
	case "Sandbox 15":
		return p.sandboxUserStateSend(a)
	case "Sandbox 16":
		return p.sandboxInspect(a)
	case "Sandbox 1": // {name of a kernel profile, ...}
		name := p.cstr(p.u64(a[2]))
		p.note("  the profile %q", name)
		if !p.kernelHasProfile(name, a) {
			p.unimplemented("putting on a sandbox profile by a name the kernel has none for", a)
			return -eNOENT
		}
		p.confine(sandboxProfile{Name: name})
		return 0
	case "Sandbox 22": // a profile the kernel has by name; of any other ENOENT, and libsandbox compiles it from its file
		if p.kernelHasProfile(p.cstr(p.u64(a[2])), a) {
			return 0
		}
		return -eNOENT
	case "Sandbox 260":
		if p.sandboxSetStorageClassCall() == 260 {
			return p.sandboxStorageClass(a, true)
		}
	case "Sandbox 261":
		if p.sandboxSetStorageClassCall() == 261 {
			return p.sandboxStorageClass(a, true)
		}
	case "Sandbox 264":
		return p.sandboxStorageClass(a, false)
	case "Sandbox 28":
		return p.sandboxReferenceRetain(a)
	case "Sandbox 29":
		return p.sandboxReferenceRelease(a)
	case "Sandbox 67": // sandbox_get_container_expected: {&expected, &second}
		p.write(p.u64(a[2]), le64(0))
		p.write(p.u64(a[2]+8), le64(0))
		return 0
	case "Quarantine 182":
		return p.quarantineResponsibilityGet3(a)
	case "Quarantine 180":
		return p.quarantineResponsibilityGet(a)
	case "Quarantine 87": // _qtn_proc_apply_to_self: always applies to calling process (measured on macOS 27.2.1; raw identifier capped at 256 bytes)
		if a[2] == 0 {
			return -eFAULT
		}
		w := p.read(a[2], 72)
		if idPtr := le.Uint64(w[8:16]); idPtr != 0 {
			p.qtnID = p.readCBytes(idPtr, 256)
		} else {
			p.qtnID = nil
		}
		p.qtnFlags = le.Uint64(w[64:72])
		return 0
	case "Quarantine 84":
		return p.quarantineSelf(a)
	case "EndpointSecurity 4", "EndpointSecurity 5", "EndpointSecurity 6", "EndpointSecurity 7", "EndpointSecurity 8",
		"EndpointSecurity 9", "EndpointSecurity 10", "EndpointSecurity 11", "EndpointSecurity 12", "EndpointSecurity 13",
		"EndpointSecurity 14", "EndpointSecurity 15", "EndpointSecurity 16", "EndpointSecurity 17", "EndpointSecurity 18",
		"EndpointSecurity 19", "EndpointSecurity 20", "EndpointSecurity 21", "EndpointSecurity 22", "EndpointSecurity 23",
		"EndpointSecurity 24", "EndpointSecurity 25", "EndpointSecurity 26", "EndpointSecurity 27", "EndpointSecurity 28",
		"EndpointSecurity 29", "EndpointSecurity 30", "EndpointSecurity 31", "EndpointSecurity 32", "EndpointSecurity 33",
		"EndpointSecurity 34", "EndpointSecurity 35", "EndpointSecurity 36", "EndpointSecurity 37", "EndpointSecurity 38",
		"EndpointSecurity 39", "EndpointSecurity 40", "EndpointSecurity 42":
		// A program telling the EndpointSecurity extension of something for the clients that
		// subscribed to hear of it (libEndpointSecuritySystem's ess_notify_*, each its own call:
		// an authentication, 4 to 7; what XProtect found, 8 and 9; a session's login, logout,
		// lock and unlock, 10 to 13; screen sharing's, 14 and 15; ssh's, 16 and 17; login's, 18
		// and 19; a background item's, 20 and 21; a profile's, 22 and 23; su's, 24; who asks for a
		// right and what was decided, 25 and 26, as authd does; sudo's, 27; a change to a user or
		// group, 28 to 40, as opendirectoryd makes; TCC's, 42). With none, as here, a Mac's kernel
		// reads nothing of what it is given and answers 0 to anyone: as measured of a user and of
		// root, of nothing, of nowhere and of zeros (tests/kernel/system/essnotify.c, macOS 27.2
		// and 27.3).
		if p.cache.Platform.Embedded() {
			break
		}
		return 0
	case "Quarantine 82":
		return p.quarantineOf(a, false)
	case "Quarantine 80":
		return p.quarantineOf(a, true)
	}
	if a[2] != 0 && p.traceActive() { // what it was given, for whoever measures it on a Mac
		p.note("  mac_syscall %s is given %s", name, hexArgs(func() []uint64 {
			b, w := p.read(a[2], 64), make([]uint64, 8)
			for i := range w {
				w[i] = le.Uint64(b[8*i:])
			}
			return w
		}()))
	}
	p.unimplemented("__mac_syscall "+name, a)
	return -eNOSYS
}

// quarantineOf is Quarantine 82, {a descriptor, &room, a buffer}: what a file is in quarantine
// by, as copyfile asks of a file it copies. That is the file's attribute com.apple.quarantine
// after "q/", with room set to how long it is; a file that has none is not in quarantine
// (ENOATTR), and with too little room nothing is written (ERANGE). Of what is no file it is
// EINVAL.
//
// Quarantine 80 asks the same of a path, {a path, &room, a buffer}, as tar asks of what it
// archives: of the file itself, not of what a symbolic link leads to.
func (p *Process) quarantineOf(a []uint64, byPath bool) int64 {
	args := p.read(a[2], 24)
	room, buffer := le.Uint64(args[8:]), le.Uint64(args[16:])
	var (
		id    hostFile
		errno int64
	)
	if byPath {
		if le.Uint64(args) == 0 {
			return -eFAULT
		}
		if _, id, errno = p.changeable(p.cstr(le.Uint64(args)), false); errno == -eNOENT {
			return errno
		}
	} else {
		f := p.fds[le.Uint64(args)]
		switch {
		case f == nil:
			return -eBADF
		case isStreamFD(f):
			return -eINVAL
		}
		id, errno = p.xattrFile(0, int64(le.Uint64(args)), 0, 0)
	}
	value, ok := p.m.xattrs[id]["com.apple.quarantine"]
	if errno != 0 || !ok { // nothing that is not the guest's to change has attributes
		return -eNOATTR
	}
	label := append([]byte("q/"), value...)
	if p.u64(room) < uint64(len(label)) {
		return -eRANGE
	}
	p.write(buffer, label)
	p.write(room, le64(uint64(len(label))))
	return 0
}

// readCBytes reads a NUL-terminated raw byte slice up to maxLen bytes from guest memory without
// UTF-8 decoding or replacement.
func (p *Process) readCBytes(addr uint64, maxLen int) []byte {
	var out []byte
	for len(out) < maxLen {
		chunk := min(64, maxLen-len(out))
		b := p.read(addr+uint64(len(out)), uint64(chunk))
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return append(out, b[:i]...)
		}
		out = append(out, b...)
	}
	return out
}

// Quarantine 180 and 182 live in quarantine.go.

// hasBoolEntitlement reports whether p holds a boolean true entitlement under key (checking DER
// entitlements first, then XML, via targetEntitlements).
func (p *Process) hasBoolEntitlement(key string) bool {
	v, ok := p.targetEntitlements().get(key)
	b, _ := v.(bool)
	return ok && b
}

// sandboxReferenceRetain is Sandbox 28 (sandbox_reference_retain_by_audit_token): {pid, pidversion,
// &outRef}. Unentitled EPERM (before arg/pid lookup) is measured on macOS 27.2.1; entitled behavior
// follows macOS 27.2.1's Sandbox kext (not measured with the entitlement): copies in 24 bytes,
// looks up live target by pid/pidversion (ESRCH if missing, mismatch, or zombie), refuses self
// with EINVAL, allocates a per-caller 1-based uint32 handle, writes it as uint64 to outRef, and
// returns 0.
func (p *Process) sandboxReferenceRetain(a []uint64) int64 {
	if !p.hasBoolEntitlement("com.apple.private.security.sandbox-reference") {
		return -ePERM
	}
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 24)
	pid64, ver64, outRef := le.Uint64(w[0:8]), le.Uint64(w[8:16]), le.Uint64(w[16:24])
	if pid64>>32 != 0 || ver64>>32 != 0 {
		return -eSRCH
	}
	pid, ver := uint32(pid64), uint32(ver64)
	target := p.m.process(pid)
	if target == nil || target.version != ver {
		return -eSRCH
	}
	if target == p {
		return -eINVAL
	}
	id := p.nextSandboxRef + 1
	p.write(outRef, le64(uint64(id))) // faults EFAULT before committing handle if outRef is invalid
	p.nextSandboxRef = id
	if p.sandboxRefs == nil {
		p.sandboxRefs = map[uint32]bool{}
	}
	p.sandboxRefs[id] = true
	return 0
}

// sandboxReferenceRelease is Sandbox 29 (sandbox_reference_release): {ref}. Unentitled EPERM is
// measured on macOS 27.2.1; entitled behavior follows macOS 27.2.1's Sandbox kext (not measured
// with the entitlement): ref == 0 or ref > 0xffffffff -> EINVAL, unknown handle -> ENOENT,
// otherwise deletes handle and returns 0.
func (p *Process) sandboxReferenceRelease(a []uint64) int64 {
	if !p.hasBoolEntitlement("com.apple.private.security.sandbox-reference") {
		return -ePERM
	}
	if a[2] == 0 {
		return -eFAULT
	}
	ref := p.u64(a[2])
	if ref == 0 || ref > 0xffffffff {
		return -eINVAL
	}
	if !p.sandboxRefs[uint32(ref)] {
		return -eNOENT
	}
	delete(p.sandboxRefs, uint32(ref))
	return 0
}

// quarantineSelf is Quarantine 84 (_qtn_proc_init_with_self): {out idLen, idBuf, out dataLen,
// dataBuf, out trackLen, trackBuf, out flags, ?}. As measured on macOS 27.2.1: all three output
// buffer pointers (idBuf, dataBuf, trackBuf) must be non-null (otherwise EINVAL); the length and
// flags fields are pure outputs, filled from the process's quarantine state (set by Quarantine 87
// and inherited across fork; empty/zero when unquarantined, with no provenance tracking blob).
// Unmapped idBuf faults (EFAULT) only when idLen > 0.
func (p *Process) quarantineSelf(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 64)
	idBuf, dataBuf, trackBuf := le.Uint64(w[8:16]), le.Uint64(w[24:32]), le.Uint64(w[40:48])
	if idBuf == 0 || dataBuf == 0 || trackBuf == 0 {
		return -eINVAL
	}
	if len(p.qtnID) > 0 {
		p.write(idBuf, p.qtnID)
	}
	le.PutUint64(w[0:8], uint64(len(p.qtnID)))
	le.PutUint64(w[16:24], 0)
	le.PutUint64(w[32:40], 0)
	le.PutUint64(w[48:56], p.qtnFlags)
	p.write(a[2], w)
	return 0
}

// sandboxOperations are names the sandbox was measured to have an operation for, on macOS
// 27.2.1 (the opendirectory- names on 27.3, asr-parser-enter on 27.3.1), and sandboxNotOperations
// names it was measured to have none for.
var (
	sandboxOperations = []string{"file-read-data", "mach-lookup", "network-outbound", "system-socket",
		"process-fork", "process-exec*", "process-info*", "process-info-pidinfo", "signal", "sysctl-read", "sysctl-write",
		"file-read*", "file-read-metadata", "file-write*", "file-write-data", "file-write-create", "file-ioctl",
		"network*", "network-inbound", "network-bind", "mach-register", "mach-priv-host-port", "user-preference-read",
		"system-fsctl", "system-info", "authorization-right-obtain", "distributed-notification-post", "job-creation",
		"lsopen", "nvram*", "pseudo-tty", "system-kext-load", "device-camera", "default",
		"mach*", "mach-task*", "mach-task-name", "mach-task-read", "mach-task-inspect", "mach-task-special-port-get",
		"mach-task-special-port-set", "mach-task-exception-port-set", "process-info-dirtycontrol", "process-info-setcontrol",
		"process-info-rusage", "process-info-listpids", "process-info-codesignature", "device-microphone",
		"opendirectory-user-modify", "asr-parser-enter"}
	sandboxNotOperations = []string{"no-such-operation", "opendirectory-user-read", "opendirectory-group-modify", "process-exec", "ipc-posix-shm", "ipc-posix-sem", "process-fork ", "Process-Fork", "", "file", "network-outbound*", "mach-task", "mach-host-special-port-get", "forbidden", "forbiddenx", "Forbidden-x", "xforbidden-x", strings.Repeat("a", 52)}
)

// A path's sandbox check says how the path is taken in its flags, as libsandbox gives them: not
// following a final link (SANDBOX_CHECK_NOFOLLOW) and only as the file's own name
// (SANDBOX_CHECK_CANONICAL), as measured of the flags sandbox_check_by_audit_token passes.
const (
	sandboxCanonical = 2
	sandboxNoFollow  = 8
)

// A check's flags also say that the process asked of is named with its version
// (sandboxCheckVersion, as the library asks with an audit token), and its result that there
// is no such process (sandboxNoSuchProcess).
const (
	sandboxCheckVersion  = 0x40000000
	sandboxNoSuchProcess = 3
)

// canonicalPath is whether path is written as the file's own name: from the root, with no
// empty, . or .. part, and no link on the way to it (nor at its end, if it is followed): as
// measured of / and /Volumes written so and with a trailing /, through .., and through /tmp.
// limit(unmeasured): a path whose letters differ in case from the file's own name, on a volume that does not mind case, is taken as written as its own name
func (p *Process) canonicalPath(path string, follow bool) bool {
	if path == "/" {
		return true
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		if i == len(parts)-1 && !follow {
			break
		}
		_, info, errno := p.describePath("lstat", "/"+strings.Join(parts[:i+1], "/"), false)
		if errno != 0 || info.mode&syscall.S_IFMT == syscall.S_IFLNK {
			return false
		}
	}
	return true
}

// sandboxCheck is Sandbox 2, {&result, pid, operation, filter type, argument, flags}, of any
// process: allowed, with a result of 0, for the filter types the
// guests use (none, 5, 6, 0x13, 0x1c, 0x22, 0x32, 0x41). A path (type 1) that is not there has a result of 2,
// which sandbox_check reports as denied even where there is no sandbox. A descriptor (type 0xf0)
// is EBADF, and the result left as it was, if it is not open. Filter types 0x13, 0x22 and 0x32 (an XPC
// service's name, which CFNetwork and akd of macOS 11 and 12 check mach-lookup of), measured on
// macOS 27.2.1 with flags 0 and 1 (tests/kernel/system/macsyscall.c), and 0x1b (a right's name, which
// authd checks authorization-right-obtain of: tests/kernel/system/sbright.c), allow any operation with a
// non-null argument, allow a null operation regardless of argument, and return EINVAL when an
// operation is named with a null argument or is none. The numbers are the kernel's, which the
// release's libsystem_sandbox gives each public filter type: the same for these on macOS 11.0.1,
// 12.6 and 27.2.1 as probed, where some others differ (public types 11, 16 and 17 between 11.0.1
// and 27.2.1), so a number is what that kernel's Sandbox says it is. A parser (type 0xf3) is
// sandboxParserCheck's. Filter types not measured stop.
func (p *Process) sandboxCheck(a []uint64) int64 {
	w := p.read(a[2], 48)
	pid, op, kind, arg, flags := le.Uint64(w[8:]), le.Uint64(w[16:]), le.Uint64(w[24:]), le.Uint64(w[32:]), le.Uint64(w[40:])
	if p.traceActive() {
		what := "no operation"
		if op != 0 && p.isMapped(op) {
			what = p.cstr(op)
		}
		p.note("  sandbox check of pid %d: %s, filter type %#x, argument %s, flags %#x", pid, what, kind, p.sandboxArgument(kind, arg), flags)
	}
	// sandbox_check_by_reference sets bit 31 in flags (0xc0000000) and passes the handle at offset 48.
	if flags&0x80000000 != 0 {
		if !p.hasBoolEntitlement("com.apple.private.security.sandbox-reference") {
			return -ePERM
		}
		ref := p.u64(a[2] + 48)
		if ref == 0 || ref > 0xffffffff {
			return -eINVAL
		}
		if !p.sandboxRefs[uint32(ref)] {
			return -eNOENT
		}
	}
	// A process by its number that is not there has a result of 3 before anything else is
	// looked at, which sandbox_check reports as 1: as measured of a number none has, of one
	// that has ended and of -1, with every filter type tried and with an operation there is
	// not (tests/kernel/system/sbright.c). Not measured so: one named with its version too.
	if flags&0xc0000000 == 0 && pid != 0 && pid != launchdPID && (pid>>32 != 0 || p.m.process(uint32(pid)) == nil) {
		p.write(le.Uint64(w), le64(sandboxNoSuchProcess))
		return 0
	}
	// An operation's name has room for 52 bytes, and a longer one is too long a name whatever
	// else is asked, though not of a process that is not there. One that begins "forbidden-" is
	// allowed one not confined whatever follows it, though nothing does and though a path asked
	// with it is not there, where "forbidden" alone and "forbiddenx" are no argument; and with
	// a path that is there, a name that is no operation's is no argument. As
	// measured with no filter and with a path (tests/kernel/system/sandboxops.c).
	name := ""
	if op != 0 {
		if name = p.cstr(op); len(name) > 52 && flags&0x80000000 == 0 { // not measured by reference
			return -eNAMETOOLONG
		}
	}
	if kind == sandboxParserFilter {
		return p.sandboxParserCheck(w, name, a)
	}
	forbidden := op != 0 && strings.HasPrefix(name, "forbidden-")
	result := uint64(0)
	switch {
	case kind == 0xf0 && p.fds[arg&0xFFFFFFFF] == nil:
		return -eBADF
	case kind <= 1 && forbidden:
	case kind == 1:
		// A path is followed to what it names, unless the check says not to follow a final
		// link (sandboxNoFollow), and with sandboxCanonical it must be written as the file's own
		// name is, or the check is denied.
		path := p.cstr(arg)
		_, info, errno := p.describePath("stat", path, flags&sandboxNoFollow == 0)
		switch {
		case errno != 0:
			result = 2
		case op != 0 && slices.Contains(sandboxNotOperations, name):
			return -eINVAL
		case flags&sandboxCanonical != 0 && !p.canonicalPath(path, flags&sandboxNoFollow == 0):
			result = 1
		case name == "file-write-data" && info.flags&flagRestricted != 0:
			// The system's integrity protection is the Sandbox's too, and of every process,
			// confined or not: writing what a file that is restricted (SF_RESTRICTED) holds is
			// denied, which is how a path is found to be one of the system's own
			// (rootless_check_trusted, which Metal asks of a GPU's bundle). As measured of
			// sixteen paths, by a user of itself and of launchd, on macOS 27.2: the seven with
			// the flag denied (/System, /bin/ls, /Library/Apple, a bundle of
			// /System/Library/Extensions), the nine without allowed (/, /Library, /private/tmp,
			// /System/Library/Extensions itself).
			// limit(unmeasured): a sandbox check of writing a restricted file's data is denied whoever asks and on every release, as measured of a user's process on macOS 27.2 with the system's integrity protection on; the other operations that write (file-write-create, which is denied of more than the restricted) are answered as allowed
			result = 1
		case name == "file-write-unlink" && info.flags&(flagRestricted|flagNoUnlink) != 0:
			// Removing a file that is restricted or not to be removed (SF_NOUNLINK, as / and
			// /Library are) is denied too, which diskarbitrationd asks of the link it makes to
			// the root volume in /Volumes before it renames the volume. As measured by root
			// and a user on macOS 27.2 of twelve paths, each followed and not, written as the
			// file's own name is or not (tests/kernel/system/sbunlink.c).
			// limit(unmeasured): a sandbox check of removing a file is denied of what is restricted or not to be removed and allowed of the rest, as measured of root and a user unconfined on macOS 27.2 with the system's integrity protection on
			result = 1
		}
	case kind == 0 && op != 0:
		// An operation by its name, of anything: no process here is confined, and a Mac's kernel
		// allows one that is not confined every operation it has (measured of those named
		// in sandboxOperations, four of them with and without the flag not to report), and says of a name it has no
		// operation for that it is no argument (EINVAL). Its list of names is the sandbox
		// extension's and in no source, so any other name stops.
		switch {
		case slices.Contains(sandboxOperations, name):
		case slices.Contains(sandboxNotOperations, name):
			return -eINVAL
		default:
			p.unimplemented("sandbox check of the operation "+name+", which was not measured to be one", a)
			return -eNOSYS
		}
	case kind == 0x13, kind == 0x1b, kind == 0x22, kind == 0x32:
		if op != 0 && (arg == 0 || slices.Contains(sandboxNotOperations, p.cstr(op))) {
			return -eINVAL
		}
	case kind == 0 && flags&0xc0000000 == 0:
		// No operation and nothing to ask it of is whether the process is in a sandbox at all,
		// which a daemon asks of itself once it has put its profile on, and ends if it is told
		// no: 1 of one that has put a profile on, of a copy of such a one and of such a one
		// asked of by another, 0 of one that has not and of the first process, as measured
		// (tests/kernel/system/sandboxed.c).
		about := p
		if pid != 0 && uint32(pid) != p.pid {
			about = p.m.process(uint32(pid))
		}
		if about != nil && about.extensions != nil {
			result = 1
		}
	case kind == 0, kind == 5, kind == 6, kind == 0x1c, kind == 0x41, kind == 0xf0:
	default:
		what := ""
		if op != 0 {
			what = " of the operation " + p.cstr(op)
		}
		p.unimplemented(fmt.Sprintf("sandbox check%s of pid %d, filter type %#x, argument %#x, flags %#x", what, pid, kind, arg, flags), a)
		return -eNOSYS
	}
	p.write(le.Uint64(w), le64(result))
	return 0
}

// sandboxArgument is a sandbox check's argument as the trace shows it: the string it names, for
// the filter types whose argument is one, or the number.
func (p *Process) sandboxArgument(kind, arg uint64) string {
	switch kind {
	case 1, 5, 6, 0x13, 0x1b, 0x1c, 0x22, 0x32:
		if arg != 0 && p.isMapped(arg) {
			return strconv.Quote(p.cstr(arg))
		}
	case sandboxParserFilter: // a domain and a name
		if arg != 0 && p.isMapped(arg) && p.isMapped(arg+15) {
			if name := p.u64(arg + 8); name != 0 && p.isMapped(name) {
				return fmt.Sprintf("domain %d, %q", uint32(p.u64(arg)), p.written(name))
			}
		}
	}
	return fmt.Sprintf("%#x", arg)
}

// sandboxPassthrough is Sandbox 12, sandbox_passthrough_access(descriptor, flags), as
// CFPreferences calls it for a plist it opened: allowed for a regular file with the flags 0x2 and
// 0x100 or neither, EACCES for one with 0x1 and for a directory, EBADF if the descriptor is not
// open. Other descriptors and flags stop.
func (p *Process) sandboxPassthrough(a []uint64) int64 {
	w := p.read(a[2], 16)
	n, flags := le.Uint64(w), le.Uint64(w[8:])
	f := p.fds[n&0xFFFFFFFF]
	if f == nil {
		return -eBADF
	}
	var kind uint16 // as fstat shows it, of the descriptors measured
	switch f.(type) {
	case *cacheFile, *dirFile, *hostFileFD:
		if info, errno := p.describeFD(f); errno == 0 {
			kind = info.mode & syscall.S_IFMT
		}
	}
	regular, dir := kind == syscall.S_IFREG, kind == syscall.S_IFDIR
	switch {
	case dir && flags == 0x102, regular && flags == 1:
		return -eACCES
	case regular && flags&^0x102 == 0:
		return 0
	}
	p.unimplemented(fmt.Sprintf("sandbox passthrough access of descriptor %d, flags %#x", n, flags), a)
	return -eNOSYS
}

// sandboxQuery is Sandbox 4, {pid, a version, buffer, size, how, ...}: a process's container,
// which is not supported where there is no sandbox (ENOTSUP), as measured on macOS 27.2.1. Told
// to (the first bit of how), the process must be the one of that version, as one known by its
// audit token is asked of, and is otherwise none (ESRCH); not told to, the version is not
// looked at. Of launchd a user is refused (EPERM), and of no process it is ESRCH. The buffer
// is not written. A process that has ended is none, waited for or not
// (tests/kernel/system/sandboxended.c, as measured). Of the kernel, pid 0, it stops.
func (p *Process) sandboxQuery(a []uint64) int64 {
	w := p.read(a[2], 40)
	pid, version, exact := le.Uint64(w), le.Uint64(w[8:]), le.Uint64(w[32:])&1 != 0
	var is lineage
	about := p.m.process(uint32(pid))
	switch {
	case pid == 0 || pid>>32 != 0:
		p.unimplemented(fmt.Sprintf("sandbox query of pid %d", pid), a)
		return -eNOSYS
	case about != nil:
		is = about.lineage
	case pid == launchdPID:
		is = launchdLineage
	default:
		return -eSRCH
	}
	switch {
	case exact && version != uint64(is.version):
		return -eSRCH
	case about == nil && p.uid != 0: // launchd
		return -ePERM
	case about == nil:
		p.unimplemented("sandbox query of launchd, by root", a)
		return -eNOSYS
	}
	return -eNOTSUP
}

// fixed is a string in a field of n bytes, cut short if it has to be to end in a zero.
func fixed(s string, n int) []byte {
	out := make([]byte, n)
	copy(out[:n-1], s)
	return out
}

// sysReboot is reboot(how, message). Nothing here restarts the machine, so it stops the run as
// unimplemented. A daemon that gives up asks the kernel to panic (RB_PANIC) and says why, which is
// said with the stop: a message that cannot be read is no reason not to stop.
func sysReboot(p *Process, a []uint64) int64 {
	const panics = 0x800 // RB_PANIC
	what := "reboot"
	if a[0]&panics != 0 {
		func() {
			defer func() {
				if _, bad := recover().(fault); bad {
					what += ", asked to panic with a message that cannot be read"
				}
			}()
			if why := p.reason(a[1]); why != "" {
				what += fmt.Sprintf(", asked to panic: %q", why)
			}
		}()
	}
	p.unimplemented(what, a)
	return -eNOSYS
}

func (p *Process) reason(addr uint64) string {
	if addr == 0 {
		return ""
	}
	return p.cstr(addr)
}

// sysAbortWithPayload is abort_with_payload(namespace, code, payload, size, reason, flags), by
// which dyld ends a program that needs a symbol it cannot find, and libsystem one that has seen a
// crash. As the kernel's source has it (abort_with_payload_internal), the process is sent SIGABRT,
// to the calling thread if it does not block it (psignal_try_thread), and the call returns 0; the
// libraries unblock SIGABRT before they ask, and end the process with terminate_with_payload of
// itself if it is still there after. As measured (tests/kernel/proc/abortpayload.c).
func sysAbortWithPayload(p *Process, a []uint64) int64 {
	p.endReason, p.endSignalWith = fmt.Sprintf("abort_with_payload namespace %d code %#x: %s", a[0], a[1], p.reason(a[4])), sigAbort
	p.note("  %s", p.endReason)
	s := pendingSignal{sig: sigAbort, status: sigAbort, pid: p.pid, uid: p.uid}
	if t := p.current; s.takes(t) {
		s.to = t
	}
	p.sendSignal(s)
	return 0
}

// sysTerminateWithPayload is terminate_with_payload(pid, namespace, code, payload, size, reason,
// flags), from the kernel's source (terminate_with_payload_internal): a pid that is not positive
// is EINVAL, one that is no process ESRCH, one the caller may not kill EPERM, and the process is
// sent SIGKILL with the reason: the calling thread, if it is the caller itself (measured:
// tests/kernel/proc/terminatepayload.c).
//
// limit(diverge): the reason a process is ended with by another (terminate_with_payload) is not kept: what waits for it or reads its crash sees a plain SIGKILL
func sysTerminateWithPayload(p *Process, a []uint64) int64 {
	pid := int32(a[0])
	if pid <= 0 {
		return -eINVAL
	}
	if uint32(pid) == p.pid {
		p.endReason, p.endSignalWith = fmt.Sprintf("terminate_with_payload namespace %d code %#x: %s", a[1], a[2], p.reason(a[5])), sigKill
		p.note("  %s", p.endReason)
		p.sendSignal(pendingSignal{sig: sigKill, status: sigKill, pid: p.pid, uid: p.uid})
		return 0
	}
	target := p.m.process(uint32(pid))
	if target == nil {
		return -eSRCH
	}
	if uint32(pid) == launchdPID {
		p.unimplemented("terminate_with_payload of launchd", a)
		return -ePERM
	}
	p.note("  terminate_with_payload of %s (pid %d): %s", target.name, pid, p.reason(a[5]))
	if !p.signals(target, sigKill) {
		return -ePERM
	}
	return 0
}

func sysOSFaultWithPayload(p *Process, a []uint64) int64 {
	p.note("  os_fault: %s", p.reason(a[4]))
	return 0
}

func sysProcInfo(p *Process, a []uint64) int64 {
	return p.procInfo(a, nil)
}

func (p *Process) procInfo(a []uint64, match *sameProcess) int64 {
	callnum, flavor, buf, size := a[0], a[2], a[4], a[5]
	p.note("  proc_info call %d flavor %d size %d", callnum, flavor, size)
	if callnum == 15 { // PROC_INFO_CALL_SET_DYLD_IMAGES
		return 0
	}
	// The second argument is a selector for LISTPIDS and a PID for
	// process queries. Each call has its own lookup and permission rules.
	switch callnum {
	case 1:
		return p.listPIDs(uint32(a[1]), uint32(a[2]), buf, size)
	case 2: // answered below
	case 3, 6: // PROC_INFO_CALL_PIDFDINFO and PROC_INFO_CALL_PIDFILEPORTINFO
		return p.pidFDInfo(uint32(a[1]), flavor, uint32(a[3]), buf, size, a)
	case 4: // PROC_INFO_CALL_KERNMSGBUF (dmesg): XNU proc_kernmsgbuf requires suser (EPERM for non-root, measured on macOS 27.2.1)
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented(fmt.Sprintf("proc_info call 4, flavor %d (as root)", flavor), a)
		return -eNOSYS
	case 5:
		return p.procSetControl(uint32(a[1]), flavor, a[3], buf, size)
	case 7:
		return p.procTerminate(uint32(a[1]))
	case 8:
		return p.procDirtyControl(uint32(a[1]), flavor, a[3])
	case 9: // PROC_INFO_CALL_PIDRUSAGE (proc_pid_rusage)
		return p.pidRusage(uint32(a[1]), flavor, buf, a)
	default:
		p.unimplemented(fmt.Sprintf("proc_info call %d, flavor %d", callnum, flavor), a)
		return -eNOSYS
	}
	pid := uint32(a[1])
	// Of the kernel, before anything else, as the source has it and as measured on macOS 27.2 of
	// every size, as root and as a user (tests/kernel/proc/pidinfoperm.c): it has no workqueue,
	// and its regions are nobody's to ask.
	if pid == 0 && flavor == pidWorkqueueInfo {
		return -eINVAL
	}
	if pid == 0 && (flavor == pidRegionInfo || flavor == pidRegionPathInfo || flavor == pidRegionPathInfo2 || flavor == pidRegionPathInfo3 || flavor == pidRegionPath) {
		return -ePERM
	}
	// proc_pidinfo checks buffer sizes before proc_find and the identity
	// comparison, even for a missing PID (extidflags.c).
	size = uint64(uint32(size))
	minimum := pidInfoMinimum[flavor]
	if buf == 0 && pidInfoSizeQuery[flavor] {
		minimum = 0
	}
	if size < minimum {
		return -eNOMEM
	}
	if flavor == pidPathInfo && size > 4096 {
		return -eOVERFLOW
	}
	if pid == 0 && match.another(lineage{}) || pid == launchdPID && match.another(launchdLineage) {
		return -eSRCH
	}
	if (pid == 0 || pid == launchdPID) && !p.mayInspect(0, flavor) {
		return -ePERM
	}
	if (pid == 0 || pid == launchdPID) && (flavor == pidListThreads || flavor == pidListThreadIDs) {
		p.unimplemented(fmt.Sprintf("proc_pidinfo thread list of pid %d by one that may ask", pid), a)
		return -eNOSYS
	}
	if pid == launchdPID {
		if flavor == pidCoalitionInfo {
			return p.kernelCoalitions(buf)
		}
		return p.launchdInfo(flavor, buf, size, a)
	}
	if pid == 0 && flavor == pidCoalitionInfo {
		return p.kernelCoalitions(buf)
	}
	if pid == 0 && flavor == pidUniqueInfo { // the kernel, of which this much is said: nothing
		p.write(buf, make([]byte, 56))
		return 56
	}
	if pid == 0 && flavor == pidPlatformInfo {
		p.write(buf, le32(0)) // PLATFORM_UNKNOWN for kernel_task, measured on macOS 27.2.1
		return 4
	}
	if pid == 0 && (flavor == pidBSDInfo || flavor == pidBSDInfoUnique) {
		info := p.m.kernelInfo()
		if flavor == pidBSDInfoUnique {
			info = append(info, make([]byte, 56)...)
		}
		p.write(buf, info)
		return int64(len(info))
	}
	// Where the kernel's program is, it has none (ESRCH, as measured); nothing else of it is answered.
	if pid == 0 && flavor != pidPathInfo {
		p.unimplemented(fmt.Sprintf("proc_pidinfo of the kernel, flavor %d", flavor), a)
		return -eNOSYS
	}
	about := p.m.process(pid)
	if about == nil && flavor == pidPlatformInfo {
		if e := p.m.ended(pid); e != nil && e.unwaited() {
			about = e // PROC_PIDPLATFORMINFO sets findzomb = 1 in XNU proc_info.c:2143 (unreaped zombies only)
		}
	}
	if about == nil || match.another(about.lineage) {
		return -eSRCH
	}
	if !p.mayInspect(about.uid, flavor) {
		return -ePERM
	}
	if (flavor == pidUniqueInfo || flavor == pidBSDInfoUnique) && about.uuid == [16]byte{} {
		p.unimplemented("proc_pidinfo's unique record of a program with no UUID", a)
		return -eNOSYS
	}
	if flavor == pidListFDs {
		return p.listFDs(about, buf, size, a)
	}
	if flavor == pidListThreads || flavor == pidListThreadIDs {
		return p.listThreads(about, flavor, buf, size)
	}
	switch r := about.record(); {
	case flavor == pidTaskAllInfo:
		p.write(buf, append(r.bsdInfo(), about.taskInfo()...))
		return 232
	case flavor == pidBSDInfo:
		p.write(buf, r.bsdInfo())
		return 136
	case flavor == pidWorkqueueInfo:
		if !about.wqOpen {
			return -eSRCH
		}
		p.write(buf, about.workqueueInfo())
		return 16
	case flavor == pidTaskInfo:
		p.write(buf, about.taskInfo())
		return 96
	case flavor == pidShortBSDInfo:
		p.write(buf, r.shortInfo(r.infoFlags()))
		return 64
	case flavor == pidPathInfo:
		return p.pathInfo(about.path, buf, size)
	case flavor == pidVnodePathInfo:
		return p.vnodePathInfo(about, buf, size)
	case flavor == pidListFileports:
		return p.listFileports(about, buf, size)
	case flavor == pidUniqueInfo:
		p.write(buf, about.uniqueInfo())
		return 56
	case flavor == pidBSDInfoUnique:
		p.write(buf, append(r.bsdInfo(), about.uniqueInfo()...))
		return 192
	case flavor == pidArchInfo: // the CPU's type and its kind
		p.write(buf, le32(cpuARM64, p.cpuSubtype()))
		return 8
	case flavor == pidCoalitionInfo: // the coalitions it is in, and three words of nothing
		p.write(buf, le64(about.coalitionsOf()[0], about.coalitionsOf()[1], 0, 0, 0))
		return 40
	case flavor == pidRegionPathInfo2:
		return p.regionPathInfo2(about, a[3], buf, size)
	case flavor == pidPlatformInfo:
		p.write(buf, le32(about.platformID))
		return 4
	case flavor == pidRegionPath:
		return p.regionPath(about, a[3], buf, size)
	case flavor == pidListDynKqueues:
		return p.listDynKqueues(about, buf, size)
	}
	// The process is there, and what was asked of it is not answered here.
	p.unimplemented(fmt.Sprintf("proc_pidinfo flavor %d, of a buffer of %d bytes", flavor, size), a)
	return -eNOSYS
}

// mayInspect is whether the process may ask proc_pidinfo's flavor of a process that runs as uid
// (proc_security_policy): of its own user's, as root, or with the privilege of asking of anyone's,
// and of the flavours anyone may ask (where a program is, the short record, the unique one, the
// coalitions and the platform) always. Anything else is refused (EPERM), after the sizes and the
// process were looked at, as measured on macOS 27.2 of every flavour, of the kernel's, launchd's
// and a root daemon's as a user's program, of a user's as root and as nobody (tests/kernel/proc/pidinfoperm.c).
// A flavour whose size is not known here (see pidInfoMinimum) is not refused, since its size
// would be checked first: those the kernel does not have (0, 16, above 35), and 35, which a Mac
// refuses too but which the kernel's source does not have.
// limit(unmeasured): the privilege of asking of anyone's is taken to be that of the entitlement com.apple.private.kernel.global-proc-info (PRIV_GLOBAL_PROC_INFO, which a policy grants); a probe with it is killed on a Mac with SIP on
func (p *Process) mayInspect(uid uint32, flavor uint64) bool {
	switch _, sized := pidInfoMinimum[flavor]; {
	case !sized:
		return true
	case flavor == pidPathInfo, flavor == pidShortBSDInfo, flavor == pidUniqueInfo, flavor == pidCoalitionInfo, flavor == pidPlatformInfo:
		return true
	}
	return p.uid == 0 || p.uid == uid || p.hasBoolEntitlement("com.apple.private.kernel.global-proc-info")
}

// kernelCoalitions is proc_pidinfo's flavour 20 of the kernel and of launchd, which are in the
// kernel's own two coalitions (see newCoalition).
func (p *Process) kernelCoalitions(buf uint64) int64 {
	p.write(buf, le64(1, 3, 0, 0, 0))
	return 40
}

// The least room proc_pidinfo takes for each flavour's record, said (ENOMEM) before anything
// else: as the kernel's source sizes them (proc_info.c), and as measured on macOS 27.2 with one
// byte less and with that many of each, of another user's process (tests/kernel/proc/pidinfoperm.c).
var pidInfoMinimum = map[uint64]uint64{
	pidListFDs: 8, pidTaskAllInfo: 232, pidBSDInfo: 136, pidTaskInfo: 96,
	pidVnodePathInfo: 2352, pidPathInfo: 1024, pidWorkqueueInfo: 16,
	pidShortBSDInfo: 64, pidListFileports: 8, pidUniqueInfo: 56,
	pidBSDInfoUnique: 192, pidArchInfo: 8, pidCoalitionInfo: 40,
	pidRegionPathInfo2: 1272, pidListDynKqueues: 8, pidPlatformInfo: 4,
	pidRegionPath: 1040, pidListThreads: 8, pidListThreadIDs: 8,
	pidThreadInfo: 112, pidRegionInfo: 96, pidRegionPathInfo: 1272, pidThreadPathInfo: 1288,
	pidThreadID64Info: 112, pidNoteExit: 4, pidRegionPathInfo3: 1272, pidExitReasonInfo: 32,
	pidExitReasonBasicInfo: 24, pidListUPtrs: 8, pidVMRTFaultInfo: 56, pidIPCTableInfo: 8,
	pidThreadSchedInfo: 8, pidThreadCounts: 8,
}

// The flavours that, given no buffer, take no room: they then say how much they would need.
var pidInfoSizeQuery = map[uint64]bool{pidListFDs: true, pidListFileports: true, pidListUPtrs: true, pidListDynKqueues: true, pidVMRTFaultInfo: true}

// The flavours of proc_pidinfo that are answered.
const (
	pidListFDs         = 1  // PROC_PIDLISTFDS: its descriptors (see procs.go)
	pidTaskAllInfo     = 2  // PROC_PIDTASKALLINFO: struct proc_taskallinfo (bsdinfo + taskinfo)
	pidBSDInfo         = 3  // PROC_PIDTBSDINFO: struct proc_bsdinfo
	pidTaskInfo        = 4  // PROC_PIDTASKINFO: struct proc_taskinfo
	pidListThreads     = 6  // PROC_PIDLISTTHREADS: thread handles
	pidVnodePathInfo   = 9  // PROC_PIDVNODEPATHINFO: struct proc_vnodepathinfo (cwd + root)
	pidPathInfo        = 11 // PROC_PIDPATHINFO: where its program is
	pidWorkqueueInfo   = 12 // PROC_PIDWORKQUEUEINFO
	pidShortBSDInfo    = 13 // PROC_PIDT_SHORTBSDINFO: struct proc_bsdshortinfo
	pidListFileports   = 14 // PROC_PIDLISTFILEPORTS: struct proc_fileportinfo[]
	pidUniqueInfo      = 17 // PROC_PIDUNIQIDENTIFIERINFO
	pidBSDInfoUnique   = 18 // PROC_PIDBSDINFOWITHUNIQID: the full record, then the unique one
	pidArchInfo        = 19 // PROC_PIDARCHINFO
	pidCoalitionInfo   = 20 // PROC_PIDCOALITIONINFO: the coalitions it is in (see newCoalition)
	pidRegionPathInfo2 = 22 // PROC_PIDREGIONPATHINFO2: struct proc_regionwithpathinfo (mapped vnodes only)
	pidListDynKqueues  = 27 // PROC_PIDLISTDYNKQUEUES: active dynamic kqueue IDs (uint64 each, returns count)
	pidListThreadIDs   = 28 // PROC_PIDLISTTHREADIDS: thread IDs
	pidPlatformInfo    = 30 // PROC_PIDPLATFORMINFO: uint32 Darwin platform ID (1=macOS, 2=iOS, ...)
	pidRegionPath      = 31 // PROC_PIDREGIONPATH: {address, length, path}

	// Those that are not answered, of which only the size is known (see pidInfoMinimum).
	pidThreadInfo          = 5  // PROC_PIDTHREADINFO
	pidRegionInfo          = 7  // PROC_PIDREGIONINFO
	pidRegionPathInfo      = 8  // PROC_PIDREGIONPATHINFO
	pidThreadPathInfo      = 10 // PROC_PIDTHREADPATHINFO
	pidThreadID64Info      = 15 // PROC_PIDTHREADID64INFO
	pidNoteExit            = 21 // PROC_PIDNOTEEXIT
	pidRegionPathInfo3     = 23 // PROC_PIDREGIONPATHINFO3
	pidExitReasonInfo      = 24 // PROC_PIDEXITREASONINFO
	pidExitReasonBasicInfo = 25 // PROC_PIDEXITREASONBASICINFO
	pidListUPtrs           = 26 // PROC_PIDLISTUPTRS
	pidVMRTFaultInfo       = 29 // PROC_PIDVMRTFAULTINFO
	pidIPCTableInfo        = 32 // PROC_PIDIPCTABLEINFO
	pidThreadSchedInfo     = 33 // PROC_PIDTHREADSCHEDINFO
	pidThreadCounts        = 34 // PROC_PIDTHREADCOUNTS

	procInfoLP64 = 0x10       // PROC_FLAG_LP64
	procInfoExec = 0x4000     // PROC_FLAG_EXEC: it was started as, or has become, a program
	noTerminal   = 0xFFFFFFFF // of a process's terminal: none
	eOVERFLOW    = 84
	eNOPOLICY    = 103
)

// bsdInfo is a struct proc_bsdinfo: flags, state, exit status, pid, parent; the user and group
// (effective, real, saved); the name twice; how many files, the group, no terminal, how nice; and when
// it started.
func (r procRecord) bsdInfo() []byte {
	info := le32(r.infoFlags(), uint32(r.state), 0, r.pid, r.parent, r.uid, r.gid, r.ruid, r.rgid, r.svuid, r.svgid, 0)
	info = append(append(info, fixed(r.name, 16)...), fixed(r.name, 32)...)
	info = append(info, le32(uint32(r.files), r.group, 0, noTerminal, 0, uint32(int32(r.nice)))...)
	return append(info, le64(uint64(r.started.Unix()), uint64(r.started.Nanosecond()/1000))...)
}

// kernelInfo is the kernel's own struct proc_bsdinfo: process 0, root's, running, the leader of a
// session, with no files and no terminal, as measured in a virtual machine on macOS 27.3
// (tests/kernel/proc/kernelproc.c).
//
// limit(unmeasured): the kernel's process is said to have started when the machine did, to the microsecond; a real one starts a fraction of a second before
func (m *Machine) kernelInfo() []byte {
	const system, leader, running = 1, 0x20, 2 // PROC_FLAG_SYSTEM, PROC_FLAG_SLEADER, SRUN
	info := append(le32(system|leader|procInfoLP64, running), make([]byte, 40)...)
	info = append(append(info, fixed("kernel_task", 16)...), fixed("kernel_task", 32)...)
	info = append(info, le32(0, 0, 0, noTerminal, 0, 0)...)
	boot := m.clock.bootTime()
	return append(info, le64(uint64(boot.Unix()), uint64(boot.Nanosecond()/1000))...)
}

// listDynKqueues answers PROC_PIDLISTDYNKQUEUES (flavor 27), returning the count of active
// dynamic kqueues (workloops) on about and copying up to size/8 uint64 IDs into buf, as measured
// on macOS 27.2.1 (returning -ENOMEM when buf != 0 && size < 8 and any dynamic kqueue exists).
func (p *Process) listDynKqueues(about *Process, buf, size uint64) int64 {
	var ids []uint64
	for id, q := range about.kqueues {
		if id != 0 && (q.made || !q.idle() || slices.ContainsFunc(about.threads, func(t *thread) bool { return t.serving == q })) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if buf == 0 {
		return int64(len(ids))
	}
	n := min(len(ids), int(size/8))
	if n > 0 {
		p.write(buf, le64(ids[:n]...))
	}
	return int64(len(ids))
}

// infoFlags are a process's flags as proc_pidinfo has them.
func (r procRecord) infoFlags() uint32 {
	flags := uint32(procInfoLP64) | r.control.Policy<<9
	if r.execed {
		flags |= procInfoExec
	}
	if r.control.DelayIdleSleep {
		flags |= delayIdleSleep
	}
	return flags
}

// shortInfo is a struct proc_bsdshortinfo: pid, parent, group, state, the name, flags, and the
// effective, real and saved user and group IDs.
func (r procRecord) shortInfo(flags uint32) []byte {
	info := append(le32(r.pid, r.parent, r.group, uint32(r.state)), fixed(r.name, 16)...)
	return append(info, le32(flags, r.uid, r.gid, r.ruid, r.rgid, r.svuid, r.svgid, 0)...)
}

const launchdPath = "/sbin/launchd"

func (p *Process) launchdIdentity(a []uint64) (lineage, bool) {
	// The first of the machine's processes, with the UUID of the release's own launchd.
	if p.m.launchdUUID == nil {
		program, errno := p.fileToRun(launchdPath)
		if errno != 0 {
			p.unimplemented("lookup of launchd's UUID, with no launchd in the release to read it from", a)
			return lineage{}, false
		}
		uuid, err := uuidOf(program)
		if err != nil {
			p.unimplemented("lookup of launchd's UUID, which its file does not give: "+err.Error(), a)
			return lineage{}, false
		}
		p.m.launchdUUID = &uuid
	}
	of := launchdLineage
	of.uuid = *p.m.launchdUUID
	return of, true
}

// launchdInfo is proc_pidinfo of launchd, as a Mac's answers a user (tests/kernel/proc/procinfo.c): the
// short record, the unique one and the path of its program; the full record, with or without
// the unique one, and its architecture are EPERM. Root is given those too, as measured in a
// virtual machine (macOS 27.2, 26B123): the full record says it leads its session and has the
// flags below, no parent and no terminal. How many files it has open is not known here, launchd
// being no process of the machine's, and is said as none (a Mac's had 128). The other flavours
// were not measured.
func (p *Process) launchdInfo(flavor, buf, size uint64, a []uint64) int64 {
	// What a Mac's launchd has set beside being a 64-bit program that was started as one: how
	// the system treats it, in bits the kernel's public headers do not name.
	const flags, leader = 0xd0000000, 0x20
	record := p.m.launchdRecord()
	full := func() []byte {
		info := record.bsdInfo()
		le.PutUint32(info, record.infoFlags()|flags|leader)
		return info
	}
	unique := func() ([]byte, bool) {
		of, ok := p.launchdIdentity(a)
		if !ok {
			return nil, false
		}
		return of.uniqueInfo(), true
	}
	switch {
	case flavor == pidShortBSDInfo:
		p.write(buf, record.shortInfo(record.infoFlags()|flags))
		return 64
	case flavor == pidPathInfo:
		return p.pathInfo(launchdPath, buf, size)
	case flavor == pidPlatformInfo:
		if p.m.launchdPlatform == nil {
			plat := uint32(p.cache.Platform)
			if program, errno := p.fileToRun(launchdPath); errno == 0 {
				if parsed, err := platformOf(program); err == nil {
					plat = parsed
				}
			}
			p.m.launchdPlatform = &plat
		}
		p.write(buf, le32(*p.m.launchdPlatform))
		return 4
	case flavor == pidUniqueInfo:
		info, ok := unique()
		if !ok {
			return -eNOSYS
		}
		p.write(buf, info)
		return 56
	case flavor == pidBSDInfo:
		p.write(buf, full())
		return 136
	case flavor == pidBSDInfoUnique:
		info, ok := unique()
		if !ok {
			return -eNOSYS
		}
		p.write(buf, append(full(), info...))
		return 192
	case flavor == pidArchInfo:
		p.write(buf, le32(cpuARM64, p.cpuSubtype()))
		return 8
	}
	p.unimplemented(fmt.Sprintf("proc_pidinfo of launchd, flavor %d", flavor), a)
	return -eNOSYS
}

// pathInfo is PROC_PIDPATHINFO: where a process's program is, into room for it and its closing
// zero (ENOMEM) and for no more than 4096 bytes (EOVERFLOW), as a Mac's kernel was measured to
// say; 0, whatever the path's length.
func (p *Process) pathInfo(path string, buf, size uint64) int64 {
	if size < uint64(len(path))+1 {
		return -eNOMEM
	}
	p.write(buf, str(path))
	return 0
}

// regionPath is proc_pidinfo's PROC_PIDREGIONPATH, which an older dyld asks of where it is itself:
// the region of a process's memory at an address, or the first above it, where it begins, how
// long it is, and the file it is of. One that is of no file (the stack, memory of its own, the
// shared cache) is EINVAL, and too little room ENOMEM, as measured on macOS 27.2.1.
func (p *Process) regionPath(about *Process, addr, buf, size uint64) int64 {
	const length = 1040
	at := about.regionFrom(addr)
	if at == nil {
		return -eINVAL
	}
	image, rest, _ := strings.Cut(at.name, ":") // what it was mapped as says whose it is
	var path string
	switch {
	case at.kind == cacheRegion, at.name == "stack", at.name == "mmap": // of no file, as measured: the shared cache, the stack, memory of its own
		return -eINVAL
	case at.kind == fileRegion && image == "dyld":
		path = guestDyld
	case at.kind == fileRegion && image == "guest": // the process's own program
		path = about.path
	case at.kind == fileRegion && image == "mmap" && strings.HasPrefix(rest, "/"):
		path = rest
	default:
		p.unimplemented("proc_pidinfo of the file a region of memory is of, for "+at.name, nil)
		return -eNOSYS
	}
	p.write(buf, append(le64(at.start, at.end-at.start), fixed(path, 1024)...))
	return length
}

// ---- sysctl ----

// XNU sys_sysctlbyname and sysctl_sysctl_name2oid bound the entire input
// before name2oid takes the first C string and removes one trailing dot.
const sysctlNameLimit = 1024 // MAXPATHLEN

func sysctlKey(raw []byte) string {
	name, _, _ := strings.Cut(string(raw), "\x00")
	return strings.TrimSuffix(name, ".")
}

var sysctlMIBs = map[[2]int32]string{
	{1, 1}: "kern.ostype", {1, 2}: "kern.osrelease", {1, 3}: "kern.osrevision", {1, 4}: "kern.version", {1, 6}: "kern.maxproc", {1, 29}: "kern.maxfilesperproc", {1, 30}: "kern.maxprocperuid", {1, 8}: "kern.argmax", {1, 9}: "kern.securelevel", {1, 10}: "kern.hostname", {1, 11}: "kern.hostid",
	{1, 65}: "kern.osversion", {1, 21}: "kern.boottime", {2, 2}: "vm.loadavg", {1, 59}: "kern.usrstack64", {1, 66}: "kern.safeboot", {1, 18}: "kern.ngroups", // KERN_NGROUPS, as the headers number it and sysconf asks it
	{6, 1}: "hw.machine", {6, 2}: "hw.model", {6, 3}: "hw.ncpu", {6, 7}: "hw.pagesize", {6, 24}: "hw.memsize",
	{6, 25}: "hw.activecpu", {6, 26}: "hw.target", {6, 27}: "hw.product", {6, 5}: "hw.physmem", {6, 4}: "hw.byteorder",
}

// sysctlNetMIBs are the network's that are asked by their numbers (traceroute and traceroute6
// ask how far a packet goes), as a Mac numbers them (measured on macOS 27.3).
var sysctlNetMIBs = map[[4]int32]string{
	{4, 2, 0, 3}: "net.inet.ip.ttl", {4, 30, 41, 3}: "net.inet6.ip6.hlim",
}

func sysSysctl(p *Process, a []uint64) int64 {
	name, namelen, oldp, oldlenp, newp, newlen := a[0], a[1], a[2], a[3], a[4], a[5]
	// sysctl_create_user_req ignores newp entirely for a zero-length write.
	if newlen == 0 {
		newp = 0
	}
	if namelen > 64 {
		return -eINVAL
	}
	raw := p.read(name, 4*namelen)
	mib := make([]int32, namelen)
	for i := range mib {
		mib[i] = int32(le.Uint32(raw[i*4:]))
	}
	if len(mib) >= 2 && mib[0] == 1 && mib[1] == 14 { // CTL_KERN, KERN_PROC: the processes there are
		return p.sysctlProcs(mib[2:], oldp, oldlenp, a)
	}
	// kern.procargs and kern.procargs2 are read-only nodes.
	if newp != 0 && len(mib) >= 2 && mib[0] == 1 && (mib[1] == 38 || mib[1] == 49) {
		return -ePERM
	}
	if len(mib) >= 2 && mib[0] == 1 && mib[1] == 49 { // KERN_PROCARGS2: what a process was started with
		return p.sysctlProcArgs(mib[2:], oldp, oldlenp, a, true)
	}
	if len(mib) >= 2 && mib[0] == 1 && mib[1] == 38 { // KERN_PROCARGS: the same without the argc prefix
		return p.sysctlProcArgs(mib[2:], oldp, oldlenp, a, false)
	}
	if len(mib) >= 5 && mib[0] == 4 && mib[1] == 17 && (mib[4] == netRouteList || mib[4] == netRouteList2) { // CTL_NET, PF_ROUTE: the interfaces there are
		return p.sysctlInterfaces(mib, oldp, oldlenp, newp, a)
	}
	if len(mib) >= 5 && mib[0] == 4 && mib[1] == 17 && (mib[4] == netRouteDump || mib[4] == netRouteFlags || mib[4] == netRouteDump2) && p.m.answersRouteDump() { // CTL_NET, PF_ROUTE: the routing table
		return p.sysctlRoutes(mib, oldp, oldlenp, newp, a)
	}
	if len(mib) >= 3 && mib[0] == 3 && mib[1] == fsTypeNFS && mib[2] == 1 && p.hasVFSTable() {
		return p.nfsClientStats(mib[3:], oldp, oldlenp, newp, a)
	}
	if len(mib) >= 2 && mib[0] == 0 && mib[1] == 3 { // name2oid
		if newlen >= sysctlNameLimit {
			return -eNAMETOOLONG
		}
		if newp == 0 {
			return -eNOENT
		}
		if !p.readableAll(newp, newlen) {
			return -eFAULT
		}
		s := sysctlKey(p.read(newp, newlen))
		vfsID := slices.Index(genericVFSNames[:], s)
		isVFS := vfsID > 0 && p.hasVFSTable()
		if !p.sysctlKnown(s) && !isVFS && !p.ipcsName(s) {
			p.note("  sysctl name2oid ENOENT %s", s)
			return -eNOENT
		}
		if oldp != 0 && oldlenp == 0 {
			return -eNOMEM
		}
		if isVFS {
			return p.sysctlPieces(oldp, oldlenp, le32(3, 0, uint32(vfsID)))
		}
		// limit(diverge): Outside vfs.generic's numbered names, name2oid assigns process-local numbers. On macOS 27.2.1 kern.ostype and kern.osrelease have fixed MIBs, and the kernel numbers those it adds as it starts as they are added (vfs.generic.vfsidlist is 3.0.102 on macOS 27.2 and 3.0.106 on 27.3).
		index := slices.Index(p.oids, s)
		if index < 0 {
			index = len(p.oids)
			p.oids = append(p.oids, s)
		}
		return p.sysctlPieces(oldp, oldlenp, le32(0x7FFF, uint32(index)))
	}
	asked := mib
	// What the rest names is called (1) or is (4), not its value: the sysctl tool asks both.
	about := int32(-1)
	if len(mib) >= 2 && mib[0] == 0 && (mib[1] == 1 || mib[1] == 4) {
		if newp != 0 {
			return -ePERM
		}
		about, mib = mib[1], mib[2:]
	}
	if len(mib) >= 3 && mib[0] == 3 && mib[1] == 0 && p.hasVFSTable() {
		return p.sysctlGenericVFS(mib[2:], about, oldp, oldlenp, newp)
	}
	var s string
	named := 2 // how many of the numbers the name is
	switch {
	case len(mib) >= 2 && mib[0] == 0x7FFF && int(mib[1]) >= 0 && int(mib[1]) < len(p.oids):
		s = p.oids[mib[1]]
	case about != 1 && len(mib) >= 2 && sysctlMIBs[[2]int32{mib[0], mib[1]}] != "":
		// By its numbers a name is asked only of one that was given by name: the numbers in
		// sysctlMIBs are the old ones, some of which a Mac now calls something else.
		s = sysctlMIBs[[2]int32{mib[0], mib[1]}]
	case about != 1 && len(mib) >= 4 && sysctlNetMIBs[[4]int32(mib)] != "": // with more after it, EISDIR (measured)
		s, named = sysctlNetMIBs[[4]int32(mib)], 4
	default:
		p.note("  sysctl mib ENOENT %v", asked)
		return -eNOENT
	}
	if about < 0 && p.ipcsName(s) {
		return p.ipcsSysctl(s, oldp, oldlenp, newp, newlen, a)
	}
	if about < 0 && s == "vfs.generic.ctlbyfsid" {
		return p.sysctlByFSID(mib[named:], oldp, oldlenp, newp, newlen, a)
	}
	// XNU rejects suffixes on scalar leaves before checking permissions.
	if f, ok := sysctlFormats[s]; about < 0 && len(mib) > named && ok && f.kind&0xf != 1 {
		return -eISDIR
	}
	if newp != 0 {
		return p.sysctlWrite(s, a)
	}
	switch about {
	case 1:
		return p.sysctlName(s, oldp, oldlenp)
	case 4:
		f, known := sysctlFormats[s]
		if !known || !p.sysctlKnown(s) {
			p.note("  sysctl format ENOENT %s", s)
			return -eNOENT
		}
		return p.sysctlPieces(oldp, oldlenp, le32(f.kind), str(f.format))
	}
	// XNU kern_sysctl.c fetch_process_cputype takes zero or one PID.
	if len(mib) > 2 && s == "sysctl.proc_cputype" {
		pid := uint32(mib[2])
		if len(mib) != 3 || pid != 0 && pid != launchdPID && p.m.process(pid) == nil {
			return -eINVAL
		}
	}
	return p.sysctlOut(s, oldp, oldlenp)
}

func (p *Process) sysctlName(s string, oldp, oldlenp uint64) int64 {
	var pieces [][]byte
	for i, part := range strings.Split(s, ".") {
		if i > 0 {
			pieces = append(pieces, []byte("."))
		}
		pieces = append(pieces, []byte(part))
	}
	return p.sysctlPieces(oldp, oldlenp, append(pieces, []byte{0})...)
}

// sysctlPieces writes an answer the kernel makes piece by piece: each piece whole or not at all,
// and ENOMEM at the first that does not fit, with the length of those before it. With no buffer
// it is the whole length.
func (p *Process) sysctlPieces(oldp, oldlenp uint64, pieces ...[]byte) int64 {
	if oldlenp == 0 {
		// sysctl_create_user_req starts with zero room when the length
		// pointer is absent. A caller with no buffer can still query.
		if oldp != 0 {
			return -eNOMEM
		}
		return 0
	}
	room, n := p.u64(oldlenp), uint64(0)
	for _, piece := range pieces {
		if oldp != 0 {
			if n+uint64(len(piece)) > room {
				p.write(oldlenp, le64(n))
				return -eNOMEM
			}
			p.write(oldp+n, piece)
		}
		n += uint64(len(piece))
	}
	p.write(oldlenp, le64(n))
	return 0
}

// sysctlFormats is what a Mac's kernel says each of these is (sysctl {0, 4, its numbers}, which
// the sysctl tool asks before it prints one): its kind, whose low bits are the type of its
// value, and how to show it. Measured on macOS 27.2.1 for the names answered here; a name's
// type is what programs are built against, and is taken to be every release's.
var sysctlFormats = map[string]struct {
	kind   uint32
	format string
}{
	"hw.activecpu":                              {0x81e00002, "I"},
	"hw.byteorder":                              {0x81e00002, "I"},
	"hw.cachelinesize":                          {0x81e00004, "Q"},
	"hw.cpu64bit_capable":                       {0x81e00002, "I"},
	"hw.cpufamily":                              {0x81e00002, "I"},
	"hw.cpusubfamily":                           {0x81e00002, "I"},
	"hw.cpusubtype":                             {0x81e00002, "I"},
	"hw.cputype":                                {0x81e00002, "I"},
	"hw.l1dcachesize":                           {0x81e00004, "Q"},
	"hw.l1icachesize":                           {0x81e00004, "Q"},
	"hw.l2cachesize":                            {0x81e00004, "Q"},
	"hw.logicalcpu":                             {0x81e00002, "I"},
	"hw.logicalcpu_max":                         {0x81e00002, "I"},
	"hw.machine":                                {0x84e00003, "A"},
	"hw.memsize":                                {0x81e00004, "Q"},
	"hw.model":                                  {0x84e00003, "A"},
	"hw.ncpu":                                   {0x81e00002, "I"},
	"hw.nperflevels":                            {0x81e00002, "I"},
	"hw.optional.arm.AdvSIMD":                   {0x81e00002, "I"},
	"hw.optional.arm.FEAT_CRC32":                {0x81e00002, "I"},
	"hw.optional.arm.FEAT_LSE":                  {0x81e00002, "I"},
	"hw.optional.arm64":                         {0x81e00002, "I"},
	"hw.optional.armv8_1_atomics":               {0x81e00002, "I"},
	"hw.optional.armv8_crc32":                   {0x81e00002, "I"},
	"hw.optional.floatingpoint":                 {0x81e00002, "I"},
	"hw.optional.neon":                          {0x81e00002, "I"},
	"hw.packages":                               {0x81e00002, "I"},
	"hw.pagesize":                               {0x81e00004, "Q"},
	"hw.pagesize32":                             {0x81e00004, "Q"},
	"hw.perflevel0.cpusperl2":                   {0x81e00002, "I"},
	"hw.perflevel0.l1dcachesize":                {0x81e00002, "I"},
	"hw.perflevel0.l1icachesize":                {0x81e00002, "I"},
	"hw.perflevel0.l2cachesize":                 {0x81e00002, "I"},
	"hw.perflevel0.logicalcpu":                  {0x81e00002, "I"},
	"hw.perflevel0.logicalcpu_max":              {0x81e00002, "I"},
	"hw.perflevel0.name":                        {0x81e00003, "A"},
	"hw.perflevel0.physicalcpu":                 {0x81e00002, "I"},
	"hw.perflevel0.physicalcpu_max":             {0x81e00002, "I"},
	"hw.physicalcpu":                            {0x81e00002, "I"},
	"hw.physicalcpu_max":                        {0x81e00002, "I"},
	"hw.physmem":                                {0x84e00002, "IU"},
	"hw.product":                                {0x84e00003, "A"},
	"hw.target":                                 {0x84e00003, "A"},
	"hw.targettype":                             {0x81e00003, "A"},
	"kern.argmax":                               {0x81e00002, "I"},
	"kern.maxfilesperproc":                      {0xc0e00002, "I"},
	"kern.maxproc":                              {0xc0e00002, "I"},
	"kern.maxprocperuid":                        {0xc0e00002, "I"},
	"kern.hostid":                               {0xc1e00002, "I"},
	"kern.securelevel":                          {0xc0e00002, "I"},
	"kern.wq_max_threads":                       {0xc0e00002, "I"},
	"kern.bootargs":                             {0x81e00003, "A"},
	"kern.bootsessionuuid":                      {0x80e00003, "A"},
	"kern.bootuuid":                             {0x81e00003, "A"},
	"kern.apfsprebootuuid":                      {0x81e00003, "A"},
	"kern.boottime":                             {0x81e00005, "S,timeval"},
	"machdep.remotetime.conversion_params":      {0x80e00005, "S,bt_params"},
	"machdep.cpu.brand_string":                  {0x80e00003, "A"},
	"kern.monotonicclock":                       {0x81400002, "IU"},
	"kern.monotonicclock_usecs":                 {0x81400004, "Q"},
	"kern.monotonicclock_rate_usecs":            {0x81400004, "Q"},
	"vfs.generic.maxtypenum":                    {0x81e00002, "I"},
	"vfs.generic.conf":                          {0x80e00001, "N"},
	"vfs.generic.vfsidlist":                     {0x80e00005, "S,fsid"},
	"vfs.generic.ctlbyfsid":                     {0xc0e00001, "N"},
	"vfs.generic.apfs.rosp":                     {0x84c00002, "I"},
	"vm.loadavg":                                {0x80e00005, "S,loadavg"},
	"kern.development":                          {0x84600002, "I"},
	"kern.hostname":                             {0xc0e00003, "A"},
	"kern.hv_vmm_present":                       {0x11e00002, "I"},
	"kern.memorystatus_level":                   {0x80e00002, "I"},
	"kern.ngroups":                              {0x81e00002, "I"},
	"kern.uuid":                                 {0x81e00003, "A"},
	"kern.sysv.shmmax":                          {0xc0e00004, "Q"},
	"kern.sysv.shmmin":                          {0xc0e00004, "Q"},
	"kern.sysv.shmmni":                          {0xc0e00004, "Q"},
	"kern.sysv.shmseg":                          {0xc0e00004, "Q"},
	"kern.sysv.shmall":                          {0xc0e00004, "Q"},
	"kern.sysv.semmni":                          {0xc0e00002, "I"},
	"kern.sysv.semmns":                          {0xc0e00002, "I"},
	"kern.sysv.semmnu":                          {0xc0e00002, "I"},
	"kern.sysv.semmsl":                          {0xc0e00002, "I"},
	"kern.sysv.semume":                          {0xc0e00002, "I"},
	"kern.iossupportversion":                    {0xc1e00003, "A"},
	"kern.osproductversion":                     {0xc1e00003, "A"},
	"kern.osproductversioncompat":               {0xc1e00003, "A"},
	"kern.osrelease":                            {0x81e00003, "A"},
	"kern.osrevision":                           {0x81e00002, "I"},
	"kern.ostype":                               {0x81e00003, "A"},
	"kern.osvariant_status":                     {0xc4e00004, "Q"},
	"kern.osversion":                            {0xc1e00003, "A"},
	"kern.safeboot":                             {0x80e00002, "I"},
	"net.netagent.registered_count":             {0x80e00002, "I"},
	"net.inet.ip.ttl":                           {0xc0e00002, "I"},
	"net.inet6.ip6.hlim":                        {0xc0e00002, "I"},
	"net.netagent.active_count":                 {0x80e00002, "I"},
	"kern.secure_kernel":                        {0x80e00002, "I"},
	"kern.usrstack64":                           {0x80e00004, "Q"},
	"kern.version":                              {0x81e00003, "A"},
	"kern.willshutdown":                         {0xc1e00002, "I"},
	"kern.willuserspacereboot":                  {0xc0e00002, "I"},
	"security.codesigning.monitor":              {0x80600002, "IU"},
	"security.mac.amfi.developer_mode_resolved": {0x80400002, "I"},
	"security.mac.amfi.developer_mode_status":   {0x83c00002, "I"},
	"security.mac.lockdown_mode_state":          {0x80e00002, "I"},
	"security.mac.sandbox.sentinel":             {0x80400003, "A"},
	"sysctl.proc_cputype":                       {0x80e00001, "I"},
	"sysctl.proc_native":                        {0x80e00002, "I"},
	"sysctl.proc_translated":                    {0x80e00002, "I"},
	"vm.pagesize":                               {0x80e00002, "I"},
	"vm.user_wire_limit":                        {0xc0e00004, "Q"},
	"vm.global_user_wire_limit":                 {0xc0e00004, "Q"},
	"vm.global_no_user_wire_amount":             {0xc0e00004, "Q"},
	"vm.vm_page_free_target":                    {0x80e00002, "I"},
}

// kern_newsysctl.c checks CTLFLAG_WR and then proc_suser unless the
// handler accepts requests from anybody. Resolve availability first:
// some entries in the Mac format table are absent on embedded systems.
func (p *Process) sysctlWrite(name string, args []uint64) int64 {
	v, ok := p.sysctlValue(name)
	if !ok {
		return -eNOENT
	}
	const writable, anybody = 0x40000000, 0x10000000
	if f, known := sysctlFormats[name]; known && (f.kind&writable == 0 || f.kind&anybody == 0 && p.uid != 0) {
		return -ePERM
	}
	if name == "kern.hostname" {
		if !p.maySeeHostname() {
			return -ePERM
		}
		return p.sysctlHostname(v.(string), args[2], args[3], args[4], args[5])
	}
	p.unimplemented("sysctl write "+name, args)
	return -eNOSYS
}

// XNU sysctl_hostname hides the device name from ordinary embedded apps.
func (p *Process) maySeeHostname() bool {
	return !p.cache.Platform.Embedded() || p.platform || p.hasBoolEntitlement("com.apple.developer.device-information.user-assigned-device-name")
}

// sysctl_io_string with truncation copies out the old name before taking
// the new one. A failed write leaves the caller's length unchanged.
func (p *Process) sysctlHostname(name string, oldp, oldlenp, newp, newlen uint64) int64 {
	if oldp != 0 {
		if oldlenp == 0 || p.u64(oldlenp) == 0 {
			return -eNOMEM
		}
		name = name[:min(uint64(len(name)), p.u64(oldlenp)-1)]
		p.write(oldp, str(name))
	}
	if newp != 0 {
		if newlen >= 256 { // MAXHOSTNAMELEN
			return -eINVAL
		}
		if !p.readableAll(newp, newlen) {
			return -eFAULT
		}
		p.m.bootIdentity.Hostname, _, _ = strings.Cut(string(p.read(newp, newlen)), "\x00")
		p.m.bootIdentity.HostnameSet = true
	}
	if oldlenp != 0 {
		p.write(oldlenp, le64(uint64(len(name)+1)))
	}
	return 0
}

// sysctlNumber is the bytes a number's sysctl gives a buffer of want bytes (of none, to be told
// its size, where filled is false): XNU sysctl_io_number narrows a quad only for an actual
// four-byte buffer, and only if it fits a signed int (ERANGE where not).
func sysctlNumber(name string, v uint64, filled bool, want uint64) ([]byte, int64) {
	data := le64(v)
	switch sysctlFormats[name].kind & 0xF {
	case 2:
		return data[:4], 0
	case 4:
		if filled && want == 4 {
			if int64(int32(v)) != int64(v) {
				return nil, -eRANGE
			}
			return data[:4], 0
		}
	default:
		if want == 4 || (want != 8 && v < 1<<31) {
			return data[:4], 0
		}
	}
	return data, 0
}

// sysctlKnown is whether the machine has the name s: a value, or a node answered by its own
// handler (vfs.generic.ctlbyfsid, sysctlByFSID).
func (p *Process) sysctlKnown(s string) bool {
	_, ok := p.sysctlValue(s)
	return ok || s == "vfs.generic.ctlbyfsid"
}

func sysSysctlbyname(p *Process, a []uint64) int64 {
	if a[1] >= sysctlNameLimit {
		return -eNAMETOOLONG
	}
	name := sysctlKey(p.read(a[0], a[1]))
	if name == "vfs.generic.conf" && p.hasVFSTable() {
		if a[4] != 0 && a[5] != 0 {
			return -ePERM
		}
		return -eISDIR // sysctlbyname supplies no filesystem number
	}
	if p.ipcsName(name) {
		return p.ipcsSysctl(name, a[2], a[3], a[4], a[5], a)
	}
	if name == "vfs.generic.ctlbyfsid" { // a node, with no command after it
		return p.sysctlByFSID(nil, a[2], a[3], a[4], a[5], a)
	}
	if a[4] != 0 && a[5] != 0 {
		return p.sysctlWrite(name, a)
	}
	return p.sysctlOut(name, a[2], a[3])
}

// kern.osvariant_status is what libsystem_darwin's os_variant knows of the system without looking:
// for each question it asks (is there internal content, can a debugger attach, ...), two bits, 2
// for no and 3 for yes, or 0 for one it is to find the answer to itself. The Mac's is what an
// Apple silicon Mac running a release build says. iOS stops ("os_variant had unexpected status")
// at a question the kernel left open, so it is told no for each the Mac leaves open.
const (
	osVariantMac = 0x70010000F388828A
	osVariantIOS = 0x70010000FBAAAAAA
)

// CPUFAMILY_ARM_* constants from XNU osfmk/mach/machine.h for Apple silicon Mac and embedded chips.
const (
	cpuFamilyFirestorm = 0x1b588bb3 // CPUFAMILY_ARM_FIRESTORM_ICESTORM (A14, M1)
	cpuFamilyBlizzard  = 0xda33d83d // CPUFAMILY_ARM_BLIZZARD_AVALANCHE (A15, M2)
	cpuFamilyIbiza     = 0xfa33415e // CPUFAMILY_ARM_IBIZA (M3)
	cpuFamilyLobos     = 0x5f4dea93 // CPUFAMILY_ARM_LOBOS (M3 Pro)
	cpuFamilyPalma     = 0x72015832 // CPUFAMILY_ARM_PALMA (M3 Max, M3 Ultra)
	cpuFamilyDonan     = 0x6f5129ac // CPUFAMILY_ARM_DONAN (M4)
	cpuFamilyBrava     = 0x17d5b93a // CPUFAMILY_ARM_BRAVA (M4 Pro, M4 Max)
)

// CPUSUBFAMILY_ARM_* constants from XNU osfmk/mach/machine.h and osfmk/arm/cpuid.c.
const (
	cpuSubfamilyHP   = 1 // CPUSUBFAMILY_ARM_HP (A8-A17 Pro phone/tablet cores)
	cpuSubfamilyHG   = 2 // CPUSUBFAMILY_ARM_HG (A8X/A9X/A10X/A12X/A12Z, base M1/M2/M3/M4)
	cpuSubfamilyHS   = 4 // CPUSUBFAMILY_ARM_HS (M1/M2/M3/M4 Pro)
	cpuSubfamilyHCHD = 5 // CPUSUBFAMILY_ARM_HC_HD (M1/M2/M3/M4 Max & Ultra)
)

// cpuFamilies is the CPUFAMILY_ARM_* of mach/machine.h of the chip in each iPhone, iPad, Apple TV,
// Vision Pro, and Apple silicon Mac (M1–M4, verified against 26B131 BuildManifest.plist ApChipID
// and XNU osfmk/arm/cpuid.c), by the product type's generation (iPhone14) or, where one generation
// has multiple chips, by the product type itself. A product it does not know has no hw.cpufamily,
// rather than another chip's.
var cpuFamilies = map[string]uint64{
	"Macmini9":        cpuFamilyFirestorm, // M1 (T8103)
	"MacBookAir10":    cpuFamilyFirestorm,
	"MacBookPro17":    cpuFamilyFirestorm,
	"iMac21":          cpuFamilyFirestorm,
	"MacBookPro18":    cpuFamilyFirestorm, // M1 Pro (T6000) and M1 Max (T6001)
	"Mac13":           cpuFamilyFirestorm, // M1 Max (T6001) and M1 Ultra (T6002)
	"Mac14":           cpuFamilyBlizzard,  // M2 (T8112), M2 Pro (T6020), M2 Max (T6021), M2 Ultra (T6022)
	"Mac15,3":         cpuFamilyIbiza,     // M3 (T8122)
	"Mac15,4":         cpuFamilyIbiza,
	"Mac15,5":         cpuFamilyIbiza,
	"Mac15,12":        cpuFamilyIbiza,
	"Mac15,13":        cpuFamilyIbiza,
	"Mac15,6":         cpuFamilyLobos, // M3 Pro (T6030)
	"Mac15,7":         cpuFamilyLobos,
	"Mac15,8":         cpuFamilyPalma, // M3 Max (T6031/T6034) and M3 Ultra (T6032)
	"Mac15,9":         cpuFamilyPalma,
	"Mac15,10":        cpuFamilyPalma,
	"Mac15,11":        cpuFamilyPalma,
	"Mac15,14":        cpuFamilyPalma,
	"Mac16,1":         cpuFamilyDonan, // M4 (T8132)
	"Mac16,2":         cpuFamilyDonan,
	"Mac16,3":         cpuFamilyDonan,
	"Mac16,10":        cpuFamilyDonan,
	"Mac16,12":        cpuFamilyDonan,
	"Mac16,13":        cpuFamilyDonan,
	"Mac16,5":         cpuFamilyBrava, // M4 Max (T6041) and M4 Pro (T6040)
	"Mac16,6":         cpuFamilyBrava,
	"Mac16,7":         cpuFamilyBrava,
	"Mac16,8":         cpuFamilyBrava,
	"Mac16,9":         cpuFamilyBrava,
	"Mac16,11":        cpuFamilyBrava,
	"iPhone8":         0x92fb37c8,         // A9 (Twister)
	"iPhone9":         0x67ceee93,         // A10 (Hurricane)
	"iPhone10":        0xe81e7ef6,         // A11 (Monsoon and Mistral)
	"iPhone11":        0x07d34b9f,         // A12 (Vortex and Tempest)
	"iPhone12":        0x462504d2,         // A13 (Lightning and Thunder)
	"iPhone13":        cpuFamilyFirestorm, // A14 (Firestorm and Icestorm)
	"iPhone14":        cpuFamilyBlizzard,  // A15 (Avalanche and Blizzard)
	"iPhone15":        0x8765edea,         // A16 (Everest and Sawtooth)
	"iPhone16":        0x2876f5b5,         // A17 Pro (Coll)
	"iPhone17":        0x204526d0,         // A18 (Tupai)
	"iPhone17,1":      0x75d4acb9,         // A18 Pro (Tahiti)
	"iPhone17,2":      0x75d4acb9,
	"iPad5":           0x2c91a47e,         // A8 and A8X (Typhoon)
	"iPad6":           0x92fb37c8,         // A9 and A9X (Twister)
	"iPad7":           0x67ceee93,         // A10 and A10X (Hurricane)
	"iPad8":           0x07d34b9f,         // A12X and A12Z
	"iPad11":          0x07d34b9f,         // A12
	"iPad12":          0x462504d2,         // A13
	"iPad13":          cpuFamilyFirestorm, // A14 and M1
	"iPad14":          cpuFamilyBlizzard,  // A15 and M2
	"iPad15":          cpuFamilyIbiza,     // M3 (Ibiza)
	"iPad15,7":        0x8765edea,         // A16
	"iPad15,8":        0x8765edea,
	"iPad16":          cpuFamilyDonan, // M4 (Donan)
	"iPad16,1":        0x2876f5b5,     // A17 Pro
	"iPad16,2":        0x2876f5b5,
	"iPod9":           0x67ceee93,        // A10 (Hurricane)
	"AppleTV5":        0x2c91a47e,        // A8 (Typhoon)
	"AppleTV6":        0x67ceee93,        // A10X (Hurricane)
	"AppleTV11":       0x07d34b9f,        // A12 (Vortex and Tempest)
	"AppleTV14":       cpuFamilyBlizzard, // A15 (Avalanche and Blizzard)
	"RealityDevice14": cpuFamilyBlizzard, // M2 (Avalanche and Blizzard)
}

// cpuSubfamilies is the CPUSUBFAMILY_ARM_* of XNU osfmk/arm/cpuid.c for products whose exact SoC
// die tier is known with certainty (verified against 26B131 BuildManifest.plist and natively on
// Mac15,9 = 5). Generations mixing HP and HG chips (e.g. iPad5/6/7/13/14) or chips absent from
// public XNU cpuid.c (A18) are omitted rather than guessed.
var cpuSubfamilies = map[string]uint64{
	"Macmini9":        cpuSubfamilyHG, // M1 (Tonga)
	"MacBookAir10":    cpuSubfamilyHG,
	"MacBookPro17":    cpuSubfamilyHG,
	"iMac21":          cpuSubfamilyHG,
	"MacBookPro18,1":  cpuSubfamilyHS, // M1 Pro (Jade Chop)
	"MacBookPro18,3":  cpuSubfamilyHS,
	"MacBookPro18,2":  cpuSubfamilyHCHD, // M1 Max (Jade Die)
	"MacBookPro18,4":  cpuSubfamilyHCHD,
	"Mac13":           cpuSubfamilyHCHD, // M1 Max / Ultra (Jade Die)
	"Mac14,2":         cpuSubfamilyHG,   // M2 (Staten)
	"Mac14,3":         cpuSubfamilyHG,
	"Mac14,7":         cpuSubfamilyHG,
	"Mac14,15":        cpuSubfamilyHG,
	"Mac14,9":         cpuSubfamilyHS, // M2 Pro (Rhodes Chop)
	"Mac14,10":        cpuSubfamilyHS,
	"Mac14,12":        cpuSubfamilyHS,
	"Mac14,5":         cpuSubfamilyHCHD, // M2 Max / Ultra (Rhodes Die)
	"Mac14,6":         cpuSubfamilyHCHD,
	"Mac14,8":         cpuSubfamilyHCHD,
	"Mac14,13":        cpuSubfamilyHCHD,
	"Mac14,14":        cpuSubfamilyHCHD,
	"Mac15,3":         cpuSubfamilyHG, // M3 (Ibiza)
	"Mac15,4":         cpuSubfamilyHG,
	"Mac15,5":         cpuSubfamilyHG,
	"Mac15,12":        cpuSubfamilyHG,
	"Mac15,13":        cpuSubfamilyHG,
	"Mac15,6":         cpuSubfamilyHS, // M3 Pro (Lobos)
	"Mac15,7":         cpuSubfamilyHS,
	"Mac15,8":         cpuSubfamilyHCHD, // M3 Max / Ultra (Palma; measured natively on Mac15,9)
	"Mac15,9":         cpuSubfamilyHCHD,
	"Mac15,10":        cpuSubfamilyHCHD,
	"Mac15,11":        cpuSubfamilyHCHD,
	"Mac15,14":        cpuSubfamilyHCHD,
	"Mac16,1":         cpuSubfamilyHG, // M4 (Donan)
	"Mac16,2":         cpuSubfamilyHG,
	"Mac16,3":         cpuSubfamilyHG,
	"Mac16,10":        cpuSubfamilyHG,
	"Mac16,12":        cpuSubfamilyHG,
	"Mac16,13":        cpuSubfamilyHG,
	"Mac16,7":         cpuSubfamilyHS, // M4 Pro (Brava-S)
	"Mac16,8":         cpuSubfamilyHS,
	"Mac16,11":        cpuSubfamilyHS,
	"Mac16,5":         cpuSubfamilyHCHD, // M4 Max (Brava-C)
	"Mac16,6":         cpuSubfamilyHCHD,
	"Mac16,9":         cpuSubfamilyHCHD,
	"iPhone8":         cpuSubfamilyHP,
	"iPhone9":         cpuSubfamilyHP,
	"iPhone10":        cpuSubfamilyHP,
	"iPhone11":        cpuSubfamilyHP,
	"iPhone12":        cpuSubfamilyHP,
	"iPhone13":        cpuSubfamilyHP,
	"iPhone14":        cpuSubfamilyHP,
	"iPhone15":        cpuSubfamilyHP,
	"iPhone16":        cpuSubfamilyHP,
	"iPad8":           cpuSubfamilyHG, // A12X / A12Z (Aruba)
	"iPad11":          cpuSubfamilyHP,
	"iPad12":          cpuSubfamilyHP,
	"iPad15":          cpuSubfamilyHG, // M3 (Ibiza)
	"iPad15,7":        cpuSubfamilyHP, // A16
	"iPad15,8":        cpuSubfamilyHP,
	"iPad16":          cpuSubfamilyHG, // M4 (Donan)
	"iPad16,1":        cpuSubfamilyHP, // A17 Pro (Coll)
	"iPad16,2":        cpuSubfamilyHP,
	"iPod9":           cpuSubfamilyHP,
	"AppleTV5":        cpuSubfamilyHP,
	"AppleTV6":        cpuSubfamilyHG, // A10X (Myst)
	"AppleTV11":       cpuSubfamilyHP,
	"AppleTV14":       cpuSubfamilyHP,
	"RealityDevice14": cpuSubfamilyHG, // M2 (Staten)
}

// cpuSubtype is CPU_SUBTYPE_ARM64_ALL (0) on pre-A12 chips (A8-A11) or plain arm64 caches, and
// CPU_SUBTYPE_ARM64E (2) on A12+ and Apple silicon Macs.
func (p *Process) cpuSubtype() uint32 {
	if p.cache != nil && p.cache.Name == "dyld_shared_cache_arm64" {
		return cpuSubtypeARM64All
	}
	model := "Macmini9,1"
	if v, ok := p.os["model"]; ok {
		model = v
	}
	switch chipFamily(model) {
	case 0x2c91a47e, 0x92fb37c8, 0x67ceee93, 0xe81e7ef6: // A8 (Typhoon), A9 (Twister), A10 (Hurricane), A11 (Monsoon/Mistral)
		return cpuSubtypeARM64All
	}
	return cpuSubtypeARM64E
}

// chipFeatures are the commpage capability bits (osfmk/arm/cpu_capabilities.h) that some chips
// before the A14 lack, each with the first generation that has it. The generations are LLVM's
// processor definitions (apple-a7 to apple-a13): A8 and A9 are ARMv8.0 with crypto; the A10 adds
// CRC32 and RDM; the A11 is ARMv8.2 (LSE, DPB, FP16); the A12 ARMv8.3 (PAuth, JSCVT, FCMA,
// LRCPC); the A13 ARMv8.4 (DotProd, FlagM, LSE2, LRCPC2, FHM). The A14 and every later chip,
// the Macs' included, have all of them. Not measured on a device.
var chipFeatures = []struct {
	bit   uint64
	first int
}{
	{0x04000000, 10},         // kHasARMv8Crc32
	{0x0000080000000000, 10}, // kHasFeatRDM
	{0x02000000, 11},         // kHasFeatLSE
	{0x00000008, 11},         // kHasFeatFP16
	{0x0010000000000000, 11}, // kHasFeatDPB
	{0x0008000000000000, 12}, // kHasFeatPAuth
	{0x0004000000000000, 12}, // kHasFeatJSCVT
	{0x0000000200000000, 12}, // kHasFeatFCMA
	{0x0001000000000000, 12}, // kHasFeatLRCPC
	{0x0000040000000000, 13}, // kHasFeatDotProd
	{0x0000010000000000, 13}, // kHasFEATFlagM
	{0x0040000000000000, 13}, // kHasFeatLSE2
	{0x0002000000000000, 13}, // kHasFeatLRCPC2
	{0x00004000, 13},         // kHasFeatFHM
	{0x0000020000000000, 14}, // kHasFEATFlagM2
	{0x0000200000000000, 14}, // kHasFeatSB
	{0x0000400000000000, 14}, // kHasFeatFRINTTS
	{0x0020000000000000, 14}, // kHasFeatDPB2
}

// chipGenerations is the A-series generation of the chips before the A14, by hw.cpufamily.
var chipGenerations = map[uint64]int{
	0x2c91a47e: 8,  // A8 (Typhoon)
	0x92fb37c8: 9,  // A9 (Twister)
	0x67ceee93: 10, // A10 (Hurricane)
	0xe81e7ef6: 11, // A11 (Monsoon and Mistral)
	0x07d34b9f: 12, // A12 (Vortex and Tempest)
	0x462504d2: 13, // A13 (Lightning and Thunder)
}

// missingFeatures is the capability bits the guest's chip lacks of those the host may have: none
// for the A14 and later, or a chip not known.
func (p *Process) missingFeatures() uint64 {
	model := "Macmini9,1"
	if v, ok := p.os["model"]; ok {
		model = v
	}
	gen, ok := chipGenerations[chipFamily(model)]
	if !ok {
		return 0
	}
	var missing uint64
	for _, f := range chipFeatures {
		if gen < f.first {
			missing |= f.bit
		}
	}
	return missing
}

// hasLSE reports whether the guest's chip implements ARMv8.1 LSE atomics (the A11 and later).
func (p *Process) hasLSE() bool { return p.missingFeatures()&0x02000000 == 0 }

// hasCRC32 reports whether the guest's chip implements the CRC32 instructions (the A10 and later).
func (p *Process) hasCRC32() bool { return p.missingFeatures()&0x04000000 == 0 }

// machExclaves is the trap for what runs beside the kernel on the chips that keep such a world
// apart (exclaves, from the A18 and the M4). A Mac without one, an M3's, was measured to answer
// every request the same way, whatever it is given: it is not supported. A chip that has them,
// or one not known here, is not answered for.
func machExclaves(p *Process, a []uint64) int64 {
	model := "Macmini9,1"
	if v, ok := p.os["model"]; ok {
		model = v
	}
	// The virtual platform's kernel determines this independently of the
	// host CPU. Its trap returns 46 unconditionally, as in XNU's
	// osfmk/kern/exclaves.c without CONFIG_EXCLAVES.
	if model == "VirtualMac2,1" {
		return kernNotSupported
	}
	switch chipFamily(model) {
	case 0, 0x204526d0, 0x75d4acb9, cpuFamilyDonan, cpuFamilyBrava: // not known, or the A18, A18 Pro, M4, M4 Pro/Max
		p.unimplemented("exclaves_ctl_trap on a chip that may have exclaves", a)
	}
	return kernNotSupported
}

// chipFamily is the hw.cpufamily of the device of a product type (iPhone11,2), or 0 for one
// cpuFamilies does not know.
func chipFamily(product string) uint64 {
	if family, ok := cpuFamilies[product]; ok {
		return family
	}
	generation, _, _ := strings.Cut(product, ",")
	if family, ok := cpuFamilies[generation]; ok {
		return family
	}
	return 0
}

// chipSubfamily is the hw.cpusubfamily of the device of a product type, or 0 for one
// cpuSubfamilies does not know.
func chipSubfamily(product string) uint64 {
	if sub, ok := cpuSubfamilies[product]; ok {
		return sub
	}
	generation, _, _ := strings.Cut(product, ",")
	if sub, ok := cpuSubfamilies[generation]; ok {
		return sub
	}
	return 0
}

// cpuCount returns the emulated machine's configured CPU count (>= 1).
func (p *Process) cpuCount() uint64 {
	if p == nil {
		return 1
	}
	return p.m.cpuCount()
}

// cpuCount returns the emulated machine's configured CPU count (>= 1).
func (m *Machine) cpuCount() uint64 {
	if m != nil && m.cpus > 1 {
		return uint64(m.cpus)
	}
	return 1
}

// sysctlValue returns a number, a string or the bytes of a kernel value.
func (p *Process) sysctlValue(name string) (any, bool) {
	if name == "vfs.generic.maxtypenum" {
		return uint64(len(macFilesystems)), p.hasVFSTable()
	}
	if name == "kern.hostname" {
		if !p.maySeeHostname() {
			return "localhost", true
		}
		if p.m != nil && p.m.bootIdentity.HostnameSet {
			return p.m.bootIdentity.Hostname, true
		}
		return "emu.local", true
	}
	if p.sysctls == nil {
		os := func(key, fallback string) string {
			if v, ok := p.os[key]; ok {
				return v
			}
			return fallback
		}
		n := func(v uint64) any { return v }
		ncpu := p.cpuCount()
		lse, crc := uint64(0), uint64(0)
		if p.hasLSE() {
			lse = 1
		}
		if p.hasCRC32() {
			crc = 1
		}
		var vmmPresent uint64
		if strings.HasPrefix(os("model", ""), "VirtualMac") {
			vmmPresent = 1
		}
		// kern.osrevision is xnu's BSD (199506), as measured on macOS 27.2.1.
		// limit(unmeasured): kern.osrevision on iOS is the same constant in xnu's source; not measured on a device.
		p.sysctls = map[string]any{
			"hw.pagesize": n(16384), "hw.pagesize32": n(16384), "vm.pagesize": n(16384), "hw.ncpu": n(ncpu), "hw.activecpu": n(ncpu),
			"hw.physicalcpu": n(ncpu), "hw.physicalcpu_max": n(ncpu), "hw.logicalcpu": n(ncpu), "hw.logicalcpu_max": n(ncpu),
			"hw.memsize": n(guestMemory), "hw.physmem": n(guestMemory), "hw.byteorder": n(1234), "hw.cputype": n(cpuARM64),
			"hw.cpusubtype": n(uint64(p.cpuSubtype())), "hw.cpu64bit_capable": n(1), "hw.cachelinesize": n(128), "hw.packages": n(1),
			"hw.nperflevels": n(1), "hw.perflevel0.logicalcpu": n(ncpu), "hw.perflevel0.physicalcpu": n(ncpu),
			"hw.perflevel0.logicalcpu_max": n(ncpu), "hw.perflevel0.physicalcpu_max": n(ncpu), "hw.machine": "arm64", "hw.model": os("model", "Macmini9,1"), "hw.product": os("model", "Macmini9,1"),
			"kern.ostype": "Darwin", "kern.osrevision": n(199506), "kern.argmax": n(1 << 20), "kern.hostid": n(0), "kern.wq_max_threads": n(512),
			"kern.maxproc": n(maxProc), "kern.maxprocperuid": n(maxProcPerUID), "kern.maxfilesperproc": n(maxFD),
			"kern.usrstack64": n(stackTop), "kern.safeboot": n(0), "kern.ngroups": n(16),
			// The kernel's security level is 0, as measured on macOS 27.3 (and as xnu starts it); a write
			// by a user is EPERM, as measured, and one by root stops the run, as sysctlWrite has no case
			// for it.
			// limit(unmeasured): kern.securelevel on iOS is 0 from xnu's source; not measured on a device.
			"kern.securelevel":   n(0),
			"kern.secure_kernel": n(0), "kern.bootargs": "", "kern.osvariant_status": n(osVariantMac), "kern.willshutdown": n(0),
			// OSKext reads get_system_inuserspacereboot. No guest reboot is in progress.
			"kern.willuserspacereboot": n(0),
			// All supported guest executables are native arm64.
			"sysctl.proc_cputype": le32(cpuARM64), "sysctl.proc_native": n(1),
			"kern.hv_vmm_present": n(vmmPresent), "sysctl.proc_translated": n(0), "kern.osrelease": os("release", "22.1.0"),
			"kern.osversion": os("build", "22A400"), "kern.osproductversion": os("version", "13.0.1"),
			"hw.optional.arm64": n(1), "hw.optional.floatingpoint": n(1),
			"hw.optional.neon": n(1), "hw.optional.armv8_1_atomics": n(lse), "hw.optional.armv8_crc32": n(crc),
			"hw.optional.arm.FEAT_LSE": n(lse), "hw.optional.arm.FEAT_CRC32": n(crc), "hw.optional.AdvSIMD": n(1),
			"hw.optional.arm.AdvSIMD": n(1), "security.mac.lockdown_mode_state": n(0), "kern.development": n(0),
			"vm.user_wire_limit": p.userWireLimit(), "vm.global_user_wire_limit": p.userWireLimit(),
			"vm.global_no_user_wire_amount": uint64(guestMemory) - p.userWireLimit(),
			"vm.vm_page_free_target":        n(4000), "kern.memorystatus_level": n(50), // half free, as host_statistics says
			"net.inet.ip.ttl": n(64), "net.inet6.ip6.hlim": n(64), // as measured, and what a raw socket sends with (rawip.go)
		}
		if p.m != nil {
			p.sysctls["kern.bootsessionuuid"] = p.m.bootIdentity.Session
			p.sysctls["security.mac.sandbox.sentinel"] = p.m.bootIdentity.Sentinel
			// The chip's name, as the kernel takes it from the device tree's /product. A tree
			// without one leaves it out: the kernel's "Apple processor" then is from its source.
			if device := p.m.device(); device != nil {
				if product := device.child("product"); product != nil {
					if name, ok := property(product.loaded, "product-soc-name"); ok {
						p.sysctls["machdep.cpu.brand_string"] = strings.TrimRight(string(name), "\x00")
					}
				}
			}
		}
		// The board, as the restore image's build manifest names it (J274AP), and less its suffix.
		board := os("board", "")
		if board != "" {
			p.sysctls["hw.target"] = board
			p.sysctls["hw.targettype"] = strings.TrimSuffix(board, "AP")
		}
		if p.cache.Platform.Embedded() {
			// An iPhone names its product where a Mac says arm64, and its board where a Mac
			// names its product; hw.product is always the product identifier on both platforms.
			product := os("model", "iPhone")
			p.sysctls["hw.machine"], p.sysctls["hw.model"], p.sysctls["hw.product"] = product, board, product
			p.sysctls["kern.osvariant_status"] = n(osVariantIOS)
		} else {
			// The limits of System V's shared memory and semaphores, which only a Mac's kernel
			// has (see sysvshm.go, sysvsem.go), as a Mac says them. It has no such names for
			// its message queues.
			for name, v := range map[string]uint64{"shmmax": shmLargest, "shmmin": 1, "shmmni": shmMost, "shmseg": shmEach, "shmall": shmAll,
				"semmni": semMost, "semmns": semMost, "semmnu": semMost, "semmsl": semMost, "semume": semUndos} {
				p.sysctls["kern.sysv."+name] = n(v)
			}
			// A Mac is in developer mode, and that is settled, unless its owner has it otherwise:
			// as two said, one of them a virtual machine nobody had set anything on (macOS
			// 27.2). An iPhone is not until its owner says so, and what its kernel then says
			// was not measured.
			p.sysctls["security.mac.amfi.developer_mode_status"] = n(1)
			p.sysctls["security.mac.amfi.developer_mode_resolved"] = n(1)
		}
		model := os("model", "Macmini9,1")
		family := chipFamily(model)
		if family != 0 {
			p.sysctls["hw.cpufamily"] = n(family)
		}
		if sub := chipSubfamily(model); sub != 0 {
			p.sysctls["hw.cpusubfamily"] = n(sub)
		}
		if !p.cache.Platform.Embedded() {
			// Apple silicon M1–M4 Macs report the E-core caches at top level (XNU kern_mib.c
			// perflevel = n_perflevels - 1) and the P-core caches under hw.perflevel0 (measured
			// natively on Mac15,9 T6031: L1I 128K/192K, L1D 64K/128K, L2 4M/16M, name "Performance";
			// M1 P-core L2 is 12M). cpusperl2 is 1 for the emulated single-CPU perflevel0.
			var pL2 uint64
			switch family {
			case cpuFamilyFirestorm:
				pL2 = 12 << 20
			case cpuFamilyBlizzard, cpuFamilyIbiza, cpuFamilyLobos, cpuFamilyPalma, cpuFamilyDonan, cpuFamilyBrava:
				pL2 = 16 << 20
			}
			if pL2 != 0 {
				p.sysctls["hw.l1icachesize"], p.sysctls["hw.l1dcachesize"], p.sysctls["hw.l2cachesize"] = n(128<<10), n(64<<10), n(4<<20)
				p.sysctls["hw.perflevel0.name"] = "Performance"
				p.sysctls["hw.perflevel0.l1icachesize"], p.sysctls["hw.perflevel0.l1dcachesize"], p.sysctls["hw.perflevel0.l2cachesize"] = n(192<<10), n(128<<10), n(pL2)
				p.sysctls["hw.perflevel0.cpusperl2"] = n(ncpu)
			}
		}
		if v, ok := p.os["iossupportversion"]; ok && v != "" {
			p.sysctls["kern.iossupportversion"] = v
		}
		if v, ok := p.os["osproductversioncompat"]; ok {
			p.sysctls["kern.osproductversioncompat"] = v
		}
		if p.cache != nil && !p.cache.Platform.Embedded() {
			// What the kernel was started from (the device tree's boot-uuid and
			// apfs-preboot-uuid, by xnu's source), which of a Mac is the group of volumes its
			// system is of, and that the number of its data volume, as measured on macOS 27.2.1
			// and in a virtual Mac. Of iOS it was not measured, and is left out.
			u := []byte(p.mountedVolume(dataFiles).uuid)
			boot := uuidText(u)
			p.sysctls["kern.bootuuid"], p.sysctls["kern.apfsprebootuuid"] = boot, boot
		}
	}
	if (name == "kern.version" || name == "kern.osrelease") && p.m != nil {
		// The kernel's own line of what it is, and the version in it, which is the release
		// of Darwin (27.2.0 of macOS 27.2.1, as measured): not what a build's number begins
		// with, which is what is said where the kernelcache cannot be read.
		line, ok := p.m.kernelVersion()
		if release, _, cut := strings.Cut(strings.TrimPrefix(line, versionStart), ":"); ok && cut && name == "kern.osrelease" {
			return release, true
		}
		if ok && name == "kern.version" {
			return line, true
		}
		p.note("  the kernel's version could not be read: %v", p.m.versionErr)
	}
	if name == "kern.uuid" && p.m != nil {
		// The kernel's own number, read from the release's kernelcache: left out where it
		// cannot be.
		if text, ok := p.m.kernelUUIDText(); ok {
			return text, true
		}
		p.note("  the kernel's number could not be read: %v", p.m.uuidErr)
		return nil, false
	}
	if v, ok := p.sysctls[name]; ok {
		return v, true
	}
	if name == "security.codesigning.monitor" && p.m != nil {
		monitor, ok := p.m.codeSigningMonitor()
		if ok {
			p.sysctls[name] = uint64(monitor)
		}
		return uint64(monitor), ok
	}
	if name == "net.netagent.registered_count" || name == "net.netagent.active_count" {
		return le32(p.m.agentCount(name == "net.netagent.active_count")), true
	}
	if name == "machdep.remotetime.conversion_params" {
		return p.m.clock.bridge.bytes(), true
	}
	if name == "vfs.generic.vfsidlist" { // all or nothing: ENOMEM and no length where it does not fit, as measured (macOS 27.3)
		if p.cache != nil && p.cache.Platform.Embedded() { // not measured
			return nil, false
		}
		return p.vfsIDList(), true
	}
	if name == "vfs.generic.apfs.rosp" {
		// Whether the system's volume is read-only, as APFS says it: 2, as measured on macOS 27.3 (a
		// virtual Mac and a Mac), as a user and as root (tests/kernel/system/apfsrosp.c).
		// limit(unmeasured): vfs.generic.apfs.rosp is 2 on every macOS release, measured on 27.3 only
		if p.cache != nil && p.cache.Platform.Embedded() { // not measured
			return nil, false
		}
		return uint64(2), true
	}
	if name == "kern.boottime" {
		// When the machine came up, as a struct timeval: a little after the guests' time since
		// boot (mach_absolute_time) began to count, as on a Mac (see reportedBoot), and moved
		// on as the time of day was (see clock).
		boot := p.m.clock.bootTime()
		return append(le64(uint64(boot.Unix())), le64(uint64(boot.Nanosecond()/1000))...), true
	}
	if name == "kern.monotonicclock_rate_usecs" {
		// How often the real-time clock the monotonic clock is read from ticks, in microseconds:
		// the virtual platform's every second, as measured in a virtual machine (macOS 27.2).
		// limit(unmeasured): kern.monotonicclock_rate_usecs is left out but on VirtualMac2,1; a Mac15,9 answers 30 (macOS 27.3), other Macs were not measured
		if p.cache != nil && p.cache.Platform.Embedded() || p.os["model"] != "VirtualMac2,1" {
			return nil, false
		}
		return uint64(1000000), true
	}
	if name == "kern.monotonicclock_usecs" || name == "kern.monotonicclock" {
		if p.cache != nil && p.cache.Platform.Embedded() {
			return nil, false // not measured on iOS
		}
		if p.os["model"] == "VirtualMac2,1" {
			// The virtual platform's real-time clock is the time of day: microseconds of it and
			// mach_absolute_time ticks, and its whole seconds as a uint64, as measured in a
			// virtual machine (macOS 27.2).
			wall, _, ticks := p.m.clock.wallBootTicks()
			if name == "kern.monotonicclock" {
				return le64(uint64(wall.Unix())), true
			}
			return le64(uint64(wall.UnixMicro()), ticks), true
		}
		// limit(diverge): kern.monotonicclock_usecs and kern.monotonicclock count from boot on a Mac other than VirtualMac2,1, where a Mac15,9's did not (macOS 27.3: 587 days, 2.6 days after it booted)
		usecs := uint64(p.m.clock.now().Sub(p.m.clock.boot).Microseconds())
		if name == "kern.monotonicclock" {
			// The same clock in whole seconds, as a uint32: on macOS 27.2.1 it reads the first
			// half of kern.monotonicclock_usecs divided by a million.
			return le32(uint32(usecs / 1000000)), true
		}
		// Two uint64s: microseconds and mach_absolute_time ticks, as measured on macOS 27.2.1.
		return le64(usecs, p.m.clock.ticks()), true
	}
	if name == "vm.loadavg" {
		// How much the machine has had to do over the last one, five and fifteen minutes, as a
		// struct loadavg: three numbers out of the scale that follows them (2048, in a word of
		// eight bytes after four that are nothing), as measured on macOS 27.2.1. They are the
		// nothing that host_statistics says of the same (HOST_LOAD_INFO).
		return append(le32(0, 0, 0, 0), le64(2048)...), true
	}
	if strings.HasPrefix(name, "hw.optional.") {
		return uint64(0), true
	}
	return nil, false
}

func (p *Process) sysctlOut(name string, oldp, oldlenp uint64) int64 {
	v, ok := p.sysctlValue(name)
	if !ok {
		p.note("  sysctl ENOENT %s", name)
		return -eNOENT
	}
	p.note("  sysctl %s", name)
	if name == "kern.hostname" {
		return p.sysctlHostname(v.(string), oldp, oldlenp, 0, 0)
	}
	var data []byte
	switch v := v.(type) {
	case string:
		data = str(v)
	case []byte:
		data = v
	case uint64:
		want := uint64(8)
		if oldlenp != 0 {
			want = p.u64(oldlenp)
		}
		var errno int64
		if data, errno = sysctlNumber(name, v, oldp != 0, want); errno != 0 {
			return errno
		}
	}
	// Unlike scalar sysctls, the conversion parameters handler copies a
	// prefix and reports its actual length (XNU bsd/kern/sys_generic.c).
	if name == "machdep.remotetime.conversion_params" && oldp != 0 {
		if oldlenp == 0 {
			return 0 // the handler asks to copy a zero-byte prefix
		}
		data = data[:min(uint64(len(data)), p.u64(oldlenp))]
	}
	if name == "kern.monotonicclock_usecs" && oldlenp != 0 {
		data = monotonicUsecsFor(data, oldp != 0, p.u64(oldlenp))
	}
	return p.sysctlPieces(oldp, oldlenp, data)
}

// monotonicUsecsFor is what of kern.monotonicclock_usecs's two numbers is copied to a buffer of
// room bytes: the first alone to one of eight, or for a size asked with no buffer and less room
// than sixteen; both otherwise, and ENOMEM where they do not fit, as measured on macOS 27.2
// (VirtualMac2,1) and 27.3 (Mac15,9).
func monotonicUsecsFor(data []byte, buffer bool, room uint64) []byte {
	if room < 16 && (room == 8 || !buffer) {
		return data[:8]
	}
	return data
}

// sysMadvise is madvise(address, length, advice): advice the emulator has no use for, taken of
// memory that is mapped and of the kinds a Mac's kernel knows (the source's list, 0 to 11); any
// other advice, and memory that is not mapped, is EINVAL, as measured of one of each.
// sysPersona is persona(what, flags, where its answer goes, of whom, ...): which persona a
// process has, which the system's own code asks of itself as it looks a name up (request 6). No
// process here has one, so, as measured of a user: of itself ESRCH, whatever version of the
// answer it asks for; of another process, or of none there is, EPERM; with no word of whom
// EFAULT. Which persona the caller has (request 4, which CoreFoundation's preferences ask) is
// ESRCH too. Root is told ESRCH of any process, as logd asks of who writes to it. What a persona
// is by its number (request 5) is, as measured of a user on macOS 27.2.1: ESRCH of the numbers
// that mean the caller's own (0 and -1), EPERM of any other, whatever else is asked with it, and
// EFAULT with no number; of root it was not measured and stops. Which persona a process has by
// its audit token (request 10, kpersona_pidinfo_audit_token, which containermanagerd asks of its
// clients) is, as measured on macOS 27.2.1 as a user and as root in a virtual machine
// (tests/kernel/system/personatoken.c): EFAULT with no token; of the caller's own token, of this
// execution, ESRCH; of any other, live or not, EPERM of a user and ESRCH of root. Not so of iOS
// and its kin, where every process is launched in a persona (containermanagerd refuses a client
// it cannot find one for, FAILED_TO_FETCH_CLIENT_LAUNCH_PERSONA), see launchPersona. Every other
// request stops.
func sysPersona(p *Process, a []uint64) int64 {
	if a[0] == 4 { // which persona the caller itself has: none, as measured
		return -eSRCH
	}
	if a[0] == 10 { // which persona the process of an audit token has
		if p.cache.Platform.Embedded() {
			return p.launchPersona(a)
		}
		if a[3] == 0 {
			return -eFAULT
		}
		if p.tokenProcess(a[3]) == p || p.uid == 0 {
			return -eSRCH
		}
		return -ePERM
	}
	if a[0] == 5 { // what a persona is, by its number: as measured of a user
		switch {
		case a[3] == 0:
			return -eFAULT
		case p.u32(a[3]) == 0 || p.u32(a[3]) == 0xFFFFFFFF: // the caller's own, which it has not
			return -eSRCH
		case p.uid != 0:
			return -ePERM
		}
		// Root is told of one that nobody made that there is none, whatever else is asked
		// with it (no room for the answer, a version there is not, flags): as measured in a
		// virtual Mac of eight numbers, and by the source. The one a Mac has while a user is
		// logged in (1000, which usermanagerd makes for the user) is not made here, as to
		// make one stops.
		return -eSRCH
	}
	if a[0] != 6 {
		p.unimplemented(fmt.Sprintf("persona request %d", a[0]), a)
		return -eNOSYS
	}
	switch pid := p.u32(a[3]); {
	case pid == p.pid:
		return -eSRCH
	case p.uid != 0:
		return -ePERM
	}
	return -eSRCH // root may ask of any, and none has one: as measured in a virtual machine, of launchd, of its parent and of no process
}

// launchPersona answers persona request 10 on iOS and its kin: every process is in a system
// persona, of type PERSONA_SYSTEM (4), of the user the process is, with an id and a name made up
// here. NOT MEASURED: what a device answers, and of which processes, is not known; this is what
// containermanagerd needs of its clients to give them their containers.
func (p *Process) launchPersona(a []uint64) int64 {
	const (
		personaID   = 499 // made up
		personaType = 4   // PERSONA_SYSTEM
		infoSize    = 348 // struct kpersona_info, as the source asserts
	)
	if a[2] == 0 || a[3] == 0 {
		return -eFAULT
	}
	version := p.u32(a[2])
	if version != 1 && version != 2 {
		return -eINVAL
	}
	uid := kauthUIDNone // a persona's for no user
	if to := p.tokenProcess(a[3]); to != nil {
		uid = to.uid
	}
	info := make([]byte, infoSize)
	le.PutUint32(info[0:], version)
	le.PutUint32(info[4:], personaID)
	le.PutUint32(info[8:], personaType)
	copy(info[88:], "system") // after the id, type, gid, groups (count and 16) and gmuid
	le.PutUint32(info[344:], uid)
	if version == 1 {
		info = info[:344] // v2 adds the persona's uid: here the process's own
	}
	p.write(a[2], info)
	return 0
}

// tokenProcess is the live process an audit token at addr is of (its pid and pid version), or nil.
func (p *Process) tokenProcess(addr uint64) *Process {
	token := p.read(addr, 32)
	if to := p.m.process(le.Uint32(token[20:])); to != nil && to.version == le.Uint32(token[28:]) {
		return to
	}
	return nil
}

// zeroPages is madvise(MADV_ZERO): the pages are zeroed, which is not advice: malloc counts on it
// for memory it gives out as zeroed. As measured: every page any of the range is in, of memory of
// no file, private or shared; of no length nothing; memory that may not be written, and a file
// mapped to be shared, EPERM; a file mapped privately, and memory a copy of the process has or
// came with (fork), ENOTSUP, of the parent as of the child; a range with nothing in part of it
// EINVAL, what comes before the gap being zeroed all the same. From the source, not measured:
// memory that may be run is EPERM, and memory inherited at a fork stays ENOTSUP whatever is
// written to it since. Memory of the shared cache, or shared by another name, stops.
func (p *Process) zeroPages(a []uint64) int64 {
	start, end := a[0]&tbiMask&^(pageSize-1), align(a[0]&tbiMask+a[1], pageSize)
	if a[1] == 0 {
		return 0
	}
	for at := start; at < end; {
		r := p.findRegion(at)
		switch {
		case r == nil:
			return -eINVAL
		case r.deny&2 != 0, r.readOnly, r.deny&4 == 0, r.kind == sharedRegion && r.name == "mapped file": // not to be written, or to be run
			return -ePERM
		case r.forked, r.kind == fileRegion:
			return -eNOTSUP
		case r.kind != zeroRegion && !(r.kind == sharedRegion && r.name == "shared memory"), r.purgeable:
			p.unimplemented("madvise to zero pages (MADV_ZERO) of memory of a kind that was not measured: "+r.name, a)
			return -eNOSYS
		}
		upTo := min(end, r.end)
		p.write(at, make([]byte, upTo-at))
		at = upTo
	}
	return 0
}

func sysMadvise(p *Process, a []uint64) int64 {
	if a[2] > 11 || p.findRegion(a[0]&tbiMask) == nil {
		return -eINVAL
	}
	if a[2] >= 7 && a[2] <= 9 {
		return p.adviseReuse(a)
	}
	if a[2] == 10 { // MADV_PAGEOUT: ENOTSUP on customer macOS 27.2.1 (XNU #if DEVELOPMENT || DEBUG)
		return -eNOTSUP
	}
	if a[2] == 11 {
		return p.zeroPages(a)
	}
	if start, end := a[0]&tbiMask&^(pageSize-1), align(a[0]&tbiMask+a[1], pageSize); a[2] <= 2 && end > start { // to be read as usual, at random or in order: the region is said to be so
		p.split(start)
		p.split(end)
		for _, r := range p.overlaps(start, end) {
			r.behavior = uint32(a[2])
		}
	}
	return 0
}
