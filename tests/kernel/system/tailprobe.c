// Recorded macOS 27.2.1 measurement probe for syscall, MACF, Mach, proc_pidinfo, and
// posix_spawn(SETEXEC) behavior. Runs natively on a Mac and under ipswrun 27.2.1 with
// identical output (recorded in expected/tailprobe/native.txt).
#include <bsm/audit.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/processor_info.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __mac_syscall(const char *policy, int call, void *arg);
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);

#ifndef O_CLOFORK
#define O_CLOFORK 0x08000000
#endif
#ifndef FD_CLOFORK
#define FD_CLOFORK 2
#endif
#define SANDBOX_CHECK_NO_REPORT 0x40000000

typedef struct {
	uint32_t attr;
	uint32_t pct;
	uint64_t interval;
	uint64_t deadline;
} cpuusage_attr_t;

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IOLBF, 0);

	if (argc == 2 && strcmp(argv[1], "--cschild") == 0) {
		uint32_t st = 0;
		csops(0, 0, &st, sizeof st);
		printf("cs_exec_inherited: hard=%d kill=%d enf=%d exec_bits=%#x\n",
		       (st & 0x100) != 0, (st & 0x200) != 0, (st & 0x1000) != 0, st & 0x700000);
		return 0;
	}
	if (argc == 4 && strcmp(argv[1], "--setexec-child") == 0) {
		int fd = atoi(argv[2]);
		const char *path = argv[3];
		int flags = fcntl(fd, F_GETFD);
		// Verify another process sees the lock still held on path (cannot acquire F_WRLCK).
		pid_t checker = fork();
		if (checker == 0) {
			int f2 = open(path, O_RDWR);
			struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 5};
			int lr = fcntl(f2, F_SETLK, &fl);
			int le = errno;
			close(f2);
			_exit(lr == -1 && (le == EAGAIN || le == EACCES) ? 0 : 1);
		}
		int st = 0;
		waitpid(checker, &st, 0);
		printf("setexec-child: fd_open=%d clofork=%d lock_held=%d\n",
		       flags != -1, flags != -1 && (flags & FD_CLOFORK) != 0, WIFEXITED(st) && WEXITSTATUS(st) == 0);
		return 0;
	}

	// 1. Sandbox forbidden-tcc-manage
	printf("sandbox forbidden-tcc-manage: plain=%d noreport=%d\n",
	       sandbox_check(getpid(), "forbidden-tcc-manage", 0),
	       sandbox_check(getpid(), "forbidden-tcc-manage", SANDBOX_CHECK_NO_REPORT));

	// 2. csops PIDOFFSET, SET_STATUS (32-bit mask, permissions, exec inheritance, fork offset)
	uint64_t off = 0xdeadbeef;
	int r0 = csops(0, 6, &off, 0);
	uint64_t offFork = 0xdeadbeef;
	int pfd[2];
	pipe(pfd);
	pid_t ch = fork();
	if (ch == 0) {
		uint64_t o = 0xdeadbeef;
		csops(0, 6, &o, 8);
		write(pfd[1], &o, sizeof o);
		_exit(0);
	}
	read(pfd[0], &offFork, sizeof offFork);
	waitpid(ch, NULL, 0);
	close(pfd[0]);
	close(pfd[1]);
	uint32_t ftmp = 0x100;
	errno = 0;
	int rPerm = csops(999999, 9, &ftmp, 4);
	int ePerm = errno;
	errno = 0;
	int rRange = csops(0, 9, &ftmp, 2);
	int eRange = errno;
	uint32_t settableMask = 0;
	if (fork() == 0) {
		uint32_t base = 0;
		csops(0, 0, &base, 4);
		uint32_t all = 0xffffffffu;
		csops(0, 9, &all, 4);
		uint32_t after = 0;
		csops(0, 0, &after, 4);
		// Test each bit individually in a child would be slow; check (after & ~base) plus already-set known bits.
		printf("csops: pidoff_r=%d same_on_fork=%d perm=%d/%d range=%d/%d settable_new_subset=%d\n",
		       r0, off == offFork, rPerm, ePerm, rRange, eRange, ((after & ~base) & ~0x00703b00u) == 0);
		_exit(0);
	}
	wait(NULL);
	(void)settableMask;
	if (fork() == 0) {
		uint32_t execBits = 0x700000;
		csops(0, 9, &execBits, 4);
		char *av[] = {argv[0], "--cschild", NULL};
		execv(argv[0], av);
		_exit(1);
	}
	wait(NULL);

	// 3. PRIO_DARWIN_THREAD & PRIO_DARWIN_PROCESS
	errno = 0;
	int tBad = getpriority(PRIO_DARWIN_THREAD, getpid());
	int tBadE = errno;
	setpriority(PRIO_DARWIN_THREAD, 0, PRIO_DARWIN_BG);
	int t1 = getpriority(PRIO_DARWIN_THREAD, 0);
	setpriority(PRIO_DARWIN_THREAD, 0, PRIO_DARWIN_NONUI);
	int t2 = getpriority(PRIO_DARWIN_THREAD, 0);
	setpriority(PRIO_DARWIN_PROCESS, 0, PRIO_DARWIN_BG);
	int p1 = getpriority(PRIO_DARWIN_PROCESS, 0);
	setpriority(PRIO_DARWIN_PROCESS, 0, PRIO_DARWIN_NONUI);
	int p2 = getpriority(PRIO_DARWIN_PROCESS, 0);
	setpriority(PRIO_DARWIN_PROCESS, 0, 0);
	printf("prio_darwin: thread_bad=%d/%d t_bg=%d t_nonui=%d p_bg=%d p_nonui=%d\n",
	       tBad, tBadE, t1, t2, p1, p2);

	int pa[2], pb[2];
	pipe(pa);
	pipe(pb);
	ch = fork();
	if (ch == 0) {
		char b;
		read(pa[0], &b, 1);
		printf("prio_darwin_ext: self=%d parent=%d\n",
		       getpriority(PRIO_DARWIN_PROCESS, 0),
		       getpriority(PRIO_DARWIN_PROCESS, getppid()));
		write(pb[1], "x", 1);
		_exit(0);
	}
	setpriority(PRIO_DARWIN_PROCESS, ch, PRIO_DARWIN_BG);
	write(pa[1], "x", 1);
	char b;
	read(pb[0], &b, 1);
	waitpid(ch, NULL, 0);
	close(pa[0]);
	close(pa[1]);
	close(pb[0]);
	close(pb[1]);

	// 4. proc_info call 4 (PROC_INFO_CALL_KERNMSGBUF) non-root -> EPERM
	char kbuf[64];
	errno = 0;
	int rKmsg = syscall(SYS_proc_info, 4, 0, 0, 0, kbuf, sizeof kbuf);
	printf("proc_info_kernmsgbuf: r=%d errno=%d\n", rKmsg, errno);

	// 5. process_policy (1, 10, 4, 3)
	ch = fork();
	if (ch == 0) {
		pause();
		_exit(0);
	}
	cpuusage_attr_t ca = {1, 50, 10, 0};
	errno = 0;
	int rSib = syscall(SYS_process_policy, 1, 10, 4, 3, &ca, ch, 0);
	int eSib = errno;
	kill(ch, SIGKILL);
	waitpid(ch, NULL, 0);
	printf("process_policy sibling: r=%d errno=%d\n", rSib, eSib);
	struct {
		uint32_t attr, pct;
		uint64_t dl;
	} ppcases[] = {
		{0x10001, 50, 0}, {0x10006, 50, 0}, {0, 50, 1}, {1, 50, 1},
		{5, 50, 0},       {5, 50, 1},       {2, 0, 0},  {2, 50, 0},
		{3, 0, 0},        {3, 50, 0},       {4, 0, 0},  {4, 50, 0},
	};
	printf("process_policy cases:");
	for (size_t i = 0; i < sizeof ppcases / sizeof *ppcases; i++) {
		cpuusage_attr_t x = {ppcases[i].attr, ppcases[i].pct, 10, ppcases[i].dl};
		errno = 0;
		int r = syscall(SYS_process_policy, 1, 10, 4, 3, &x, getpid(), 0);
		printf(" %d/%d", r, r == 0 ? 0 : errno);
	}
	printf("\n");

	// 6. Quarantine 87 & 84
	if (fork() == 0) {
		uint8_t qa[0x48] = {0}, qb[0x48] = {0};
		char idbuf[512], databuf[64], trackbuf[64];
		uint64_t aNull[8] = {0, 0, 0, (uint64_t)databuf, 0, (uint64_t)trackbuf, 0, 0};
		errno = 0;
		int rNull = __mac_syscall("Quarantine", 84, aNull);
		int eNull = errno;
		uint64_t aUnmap[8] = {0, 1, 0, (uint64_t)databuf, 0, (uint64_t)trackbuf, 0, 0};
		int rUnmapClean = __mac_syscall("Quarantine", 84, aUnmap);
		const char rawid[] = {'a', (char)0xff, (char)0xfe, 'z', 0};
		uint64_t q87[12] = {999999, (uint64_t)rawid, 0, (uint64_t)qa, (uint64_t)qb, 0, 0, 0, 6};
		int r87 = __mac_syscall("Quarantine", 87, q87);
		errno = 0;
		int rUnmapQtn = __mac_syscall("Quarantine", 84, aUnmap);
		int eUnmapQtn = errno;
		memset(idbuf, 0xaa, sizeof idbuf);
		uint64_t aGet[8] = {0, (uint64_t)idbuf, 0, (uint64_t)databuf, 0, (uint64_t)trackbuf, 0, 0};
		int r84 = __mac_syscall("Quarantine", 84, aGet);
		uint8_t saved[5];
		memcpy(saved, idbuf, 5);
		char longid[512];
		memset(longid, 'A', 511);
		longid[511] = 0;
		uint64_t qLong[12] = {0, (uint64_t)longid, 0, (uint64_t)qa, (uint64_t)qb, 0, 0, 0, 6};
		__mac_syscall("Quarantine", 87, qLong);
		uint64_t aLong[8] = {0, (uint64_t)idbuf, 0, (uint64_t)databuf, 0, (uint64_t)trackbuf, 0, 0};
		__mac_syscall("Quarantine", 84, aLong);
		printf("quarantine: null=%d/%d clean_unmap=%d r87=%d qtn_unmap=%d/%d r84=%d len=%llu flags_lo=%llu bytes=%02x%02x%02x%02x%02x cap=%llu\n",
		       rNull, eNull, rUnmapClean, r87, rUnmapQtn, eUnmapQtn, r84, aGet[0], aGet[6] & 0xff,
		       saved[0], saved[1], saved[2], saved[3], saved[4], aLong[0]);
		_exit(0);
	}
	wait(NULL);

	// 7. Host / processor / processor_set MIG routines
	mach_port_t host = mach_host_self();
	kernel_version_t kver = {0};
	kern_return_t krKv = host_kernel_version(host, kver);
	char sysKv[512] = {0};
	size_t sysKvLen = sizeof sysKv;
	sysctlbyname("kern.version", sysKv, &sysKvLen, NULL, 0);
	printf("host_kernel_version: kr=%d matches_sysctl=%d\n", krKv, strcmp(kver, sysKv) == 0);

	natural_t ncpu = 0;
	processor_info_array_t pinfo = NULL;
	mach_msg_type_number_t pcnt = 0;
	kern_return_t krBasic = host_processor_info(host, PROCESSOR_BASIC_INFO, &ncpu, &pinfo, &pcnt);
	int masters = 0, running = 0;
	if (krBasic == 0) {
		processor_basic_info_t bi = (processor_basic_info_t)pinfo;
		for (natural_t i = 0; i < ncpu; i++) {
			if (bi[i].is_master) masters++;
			if (bi[i].running) running++;
		}
		vm_deallocate(mach_task_self(), (vm_address_t)pinfo, pcnt * sizeof(int));
	}
	pinfo = NULL;
	pcnt = 0;
	kern_return_t krLoad = host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &ncpu, &pinfo, &pcnt);
	if (krLoad == 0 && pinfo) vm_deallocate(mach_task_self(), (vm_address_t)pinfo, pcnt * sizeof(int));
	kern_return_t krF3 = host_processor_info(host, 3, &ncpu, &pinfo, &pcnt);
	kern_return_t krF999 = host_processor_info(host, 999, &ncpu, &pinfo, &pcnt);
	printf("host_processor_info: basic=%d all_running=%d masters=%d load=%d f3=%d f999=%d\n",
	       krBasic, running == (int)ncpu, masters, krLoad, krF3, krF999);

	mach_port_t pset = MACH_PORT_NULL;
	kern_return_t krPset = processor_set_default(host, &pset);
	printf("pset_info(kr=%d):", krPset);
	int psflavs[] = {1, 3, 5, 10, 11, 20, 21, 30, 31, 999};
	for (size_t i = 0; i < sizeof psflavs / sizeof *psflavs; i++) {
		mach_port_t oh = MACH_PORT_NULL;
		int buf[8] = {0};
		mach_msg_type_number_t c = 8;
		kern_return_t kr = processor_set_info(pset, psflavs[i], &oh, (processor_set_info_t)buf, &c);
		if (psflavs[i] == 5 && kr == 0) {
			printf(" 5:0/%u/ncpu>=1:%d/pol:%d", c, buf[0] >= 1, buf[1]);
		} else if (kr == 0) {
			printf(" %d:0/%u/%d", psflavs[i], c, buf[0]);
			if (c >= 2) printf(",%d", buf[1]);
		} else {
			printf(" %d:%d", psflavs[i], kr);
		}
	}
	printf("\n");
	struct processor_set_load_info linfo = {0};
	mach_msg_type_number_t lcnt = PROCESSOR_SET_LOAD_INFO_COUNT;
	kern_return_t krStat = processor_set_statistics(pset, PROCESSOR_SET_LOAD_INFO, (processor_set_info_t)&linfo, &lcnt);
	lcnt = 2;
	kern_return_t krStatShort = processor_set_statistics(pset, PROCESSOR_SET_LOAD_INFO, (processor_set_info_t)&linfo, &lcnt);
	lcnt = PROCESSOR_SET_LOAD_INFO_COUNT;
	kern_return_t krStatBad = processor_set_statistics(pset, 99, (processor_set_info_t)&linfo, &lcnt);
	printf("pset_stats: ok=%d tasks>=1:%d threads>=1:%d mf>0:%d short=%d bad=%d\n",
	       krStat, linfo.task_count >= 1, linfo.thread_count >= 1, linfo.mach_factor > 0, krStatShort, krStatBad);

	// 8. thread_set_policy
	struct policy_timeshare_base base = {.base_priority = 31};
	struct policy_timeshare_limit lim = {.max_priority = 31};
	mach_port_t tports[] = {MACH_PORT_NULL, pset, host, mach_task_self(), MACH_PORT_DEAD};
	printf("thread_set_policy:");
	for (size_t i = 0; i < 5; i++) {
		kern_return_t kr = thread_set_policy(mach_thread_self(), tports[i], POLICY_TIMESHARE,
		                                     (policy_base_t)&base, POLICY_TIMESHARE_BASE_COUNT,
		                                     (policy_limit_t)&lim, POLICY_TIMESHARE_LIMIT_COUNT);
		printf(" %d", kr);
	}
	printf("\n");

	// 9. thread_set_exception_ports & thread_get_exception_ports
	mach_port_t self = mach_task_self(), th = mach_thread_self(), up = MACH_PORT_NULL;
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &up);
	mach_port_insert_right(self, up, up, MACH_MSG_TYPE_MAKE_SEND);
	printf("thread_exc_err: beh=%d flav=%d prot=%d bt=%d host=%d dead=%d null_beh=%d null_flav=%d\n",
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, up, 99, ARM_THREAD_STATE64),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, up, EXCEPTION_DEFAULT, 999),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, up, EXCEPTION_IDENTITY_PROTECTED, ARM_THREAD_STATE64),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, up, EXCEPTION_DEFAULT | MACH_EXCEPTION_BACKTRACE_PREFERRED, ARM_THREAD_STATE64),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, host, EXCEPTION_DEFAULT, ARM_THREAD_STATE64),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, MACH_PORT_DEAD, EXCEPTION_DEFAULT, ARM_THREAD_STATE64),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, MACH_PORT_NULL, 99, 0),
	       thread_set_exception_ports(th, EXC_MASK_RESOURCE, MACH_PORT_NULL, EXCEPTION_DEFAULT, 999));
	kern_return_t krSet = thread_set_exception_ports(th, EXC_MASK_RESOURCE, up, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
	exception_mask_t masks[EXC_TYPES_COUNT];
	mach_msg_type_number_t mcnt = EXC_TYPES_COUNT;
	mach_port_t eports[EXC_TYPES_COUNT];
	exception_behavior_t ebeh[EXC_TYPES_COUNT];
	thread_state_flavor_t eflav[EXC_TYPES_COUNT];
	kern_return_t krGet = thread_get_exception_ports(th, EXC_MASK_RESOURCE, masks, &mcnt, eports, ebeh, eflav);
	printf("thread_exc_roundtrip: set=%d get=%d cnt=%u mask=%#x same=%d beh=%#x flav=%d\n",
	       krSet, krGet, mcnt, mcnt ? masks[0] : 0, mcnt ? (eports[0] == up) : 0, mcnt ? ebeh[0] : 0, mcnt ? eflav[0] : 0);
	thread_set_exception_ports(th, EXC_MASK_RESOURCE, MACH_PORT_NULL, EXCEPTION_DEFAULT, 0);
	mach_port_deallocate(self, up);

	// 10. kqueue F_GETFD and posix_spawn(POSIX_SPAWN_SETEXEC)
	int kq = kqueue();
	printf("kqueue F_GETFD=%#x\n", fcntl(kq, F_GETFD));
	close(kq);

	// Failed SETEXEC file action leaves caller fd open
	int nf = open("/dev/null", O_RDONLY);
	posix_spawn_file_actions_t fa;
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addclose(&fa, nf);
	posix_spawn_file_actions_adddup2(&fa, 777, 10);
	posix_spawnattr_t sa;
	posix_spawnattr_init(&sa);
	posix_spawnattr_setflags(&sa, POSIX_SPAWN_SETEXEC);
	char *targv[] = {argv[0], "--cschild", NULL};
	int rcFail = posix_spawn(NULL, argv[0], &fa, &sa, targv, NULL);
	printf("setexec_fail_action: rc=%d fd_open=%d\n", rcFail, fcntl(nf, F_GETFD) != -1);
	close(nf);
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&sa);

	// SETEXEC + SETPGROUP on session leader -> SIGKILL (9)
	ch = fork();
	if (ch == 0) {
		setsid();
		posix_spawnattr_t a2;
		posix_spawnattr_init(&a2);
		posix_spawnattr_setflags(&a2, POSIX_SPAWN_SETEXEC | POSIX_SPAWN_SETPGROUP);
		posix_spawnattr_setpgroup(&a2, 0);
		posix_spawn(NULL, argv[0], NULL, &a2, targv, NULL);
		_exit(99);
	}
	int st = 0;
	waitpid(ch, &st, 0);
	printf("setexec_session_leader_pgroup: sig=%d\n", WIFSIGNALED(st) ? WTERMSIG(st) : -1);

	// SETEXEC + CLOEXEC_DEFAULT + FD_CLOFORK + F_SETLK lock preservation
	char lockpath[128];
	snprintf(lockpath, sizeof lockpath, "%s/tailprobe-lock-%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	ch = fork();
	if (ch == 0) {
		int lf = open(lockpath, O_RDWR | O_CREAT | O_TRUNC | O_CLOFORK, 0600);
		write(lf, "hello", 5);
		struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 5};
		fcntl(lf, F_SETLK, &fl);
		posix_spawn_file_actions_t fa2;
		posix_spawn_file_actions_init(&fa2);
		posix_spawn_file_actions_addinherit_np(&fa2, 1);
		posix_spawn_file_actions_addinherit_np(&fa2, lf);
		posix_spawnattr_t a3;
		posix_spawnattr_init(&a3);
		posix_spawnattr_setflags(&a3, POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT);
		char fds[16];
		snprintf(fds, sizeof fds, "%d", lf);
		char *av[] = {argv[0], "--setexec-child", fds, lockpath, NULL};
		posix_spawn(NULL, argv[0], &fa2, &a3, av, NULL);
		_exit(98);
	}
	waitpid(ch, NULL, 0);
	unlink(lockpath);

	// 11. PROC_PIDPLATFORMINFO (30), Quarantine 182, unentitled Sandbox 28/29, getaudit_addr NULL
	uint32_t platSelf = 0, platLaunchd = 0, platKernel = 99, platZomb = 0, platReaped = 0;
	int rPSelf = syscall(SYS_proc_info, 2, getpid(), 30, 0, &platSelf, 4);
	int rPLaunchd = syscall(SYS_proc_info, 2, 1, 30, 0, &platLaunchd, 4);
	int rPKernel = syscall(SYS_proc_info, 2, 0, 30, 0, &platKernel, 4);
	errno = 0; int rPShort = syscall(SYS_proc_info, 2, 999999, 30, 0, NULL, 2); int ePShort = errno;
	errno = 0; int rPMiss = syscall(SYS_proc_info, 2, 999999, 30, 0, NULL, 4); int ePMiss = errno;
	errno = 0; int rPNull = syscall(SYS_proc_info, 2, getpid(), 30, 0, NULL, 4); int ePNull = errno;

	audit_token_t mytok;
	mach_msg_type_number_t mcnt2 = TASK_AUDIT_TOKEN_COUNT;
	task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&mytok, &mcnt2);
	uint8_t out1[32] = {0}, out2[32] = {0};
	uint64_t optZero = 0;
	uint64_t q1[25] = {mytok.val[5], mytok.val[7], (uint64_t)out1};
	uint64_t q2Orig[25] = {mytok.val[5], mytok.val[7], (uint64_t)out2, (uint64_t)&optZero};
	uint64_t q2[25];
	memcpy(q2, q2Orig, sizeof q2);
	int rQ1 = __mac_syscall("Quarantine", 182, q1);
	int rQ2 = __mac_syscall("Quarantine", 182, q2);
	int q2Mut = (memcmp(q2, q2Orig, sizeof q2) != 0) || (optZero != 0);

	// Forked child inherits parent's responsible token; waitid(WEXITED|WNOWAIT) yields deterministic zombie.
	int zp[2]; pipe(zp);
	ch = fork();
	if (ch == 0) {
		audit_token_t cat;
		mach_msg_type_number_t ccnt = TASK_AUDIT_TOKEN_COUNT;
		task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&cat, &ccnt);
		uint8_t cout[32] = {0};
		uint64_t qc[25] = {cat.val[5], cat.val[7], (uint64_t)cout};
		__mac_syscall("Quarantine", 182, qc);
		write(zp[1], &cat, sizeof cat);
		write(zp[1], cout, 32);
		_exit(0);
	}
	audit_token_t ztok;
	uint8_t childResp[32] = {0};
	read(zp[0], &ztok, sizeof ztok);
	read(zp[0], childResp, 32);
	close(zp[0]); close(zp[1]);
	siginfo_t zsi = {0};
	waitid(P_PID, ch, &zsi, WEXITED | WNOWAIT);
	int rPZomb = syscall(SYS_proc_info, 2, ch, 30, 0, &platZomb, 4);
	uint8_t qtok[32] = {0};
	uint64_t qz[25] = {ztok.val[5], ztok.val[7], (uint64_t)qtok};
	errno = 0; int rQZomb = __mac_syscall("Quarantine", 182, qz); int eQZomb = errno;
	waitpid(ch, NULL, 0);
	errno = 0; int rPReaped = syscall(SYS_proc_info, 2, ch, 30, 0, &platReaped, 4); int ePReaped = errno;

	uint32_t platExtOk = 0, platExtBad = 0;
	int rPExtOk = syscall(SYS_proc_info_extended_id, 2, mytok.val[5], 30, 1, mytok.val[7], 0, &platExtOk, 4);
	errno = 0; int rPExtBad = syscall(SYS_proc_info_extended_id, 2, mytok.val[5], 30, 1, mytok.val[7] + 1, 0, &platExtBad, 4); int ePExtBad = errno;
	printf("pidplatform: self=%d/%u launchd=%d/%u kern=%d/%u short=%d/%d miss=%d/%d null=%d/%d zomb=%d/%u reaped=%d/%d ext=%d/%u,%d/%d\n",
	       rPSelf, platSelf, rPLaunchd, platLaunchd, rPKernel, platKernel,
	       rPShort, ePShort, rPMiss, ePMiss, rPNull, ePNull, rPZomb, platZomb, rPReaped, ePReaped,
	       rPExtOk, platExtOk, rPExtBad, ePExtBad);

	// Obtain launchd's audit_token via bootstrap_port reply trailer and query Quarantine 182 & flavor 30 extended_id.
	mach_port_t lrp = MACH_PORT_NULL;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &lrp);
	struct { mach_msg_header_t hdr; uint32_t magic, ver, kind, dlen, cnt; } lreq = {0};
	lreq.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	lreq.hdr.msgh_size = sizeof lreq;
	lreq.hdr.msgh_remote_port = bootstrap_port;
	lreq.hdr.msgh_local_port = lrp;
	lreq.hdr.msgh_id = 0x40000000 | 401;
	lreq.magic = 0x40585043; lreq.ver = 5; lreq.kind = 0xf000; lreq.dlen = 4; lreq.cnt = 0;
	mach_msg(&lreq.hdr, MACH_SEND_MSG, sizeof lreq, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	uint8_t lrbuf[512] = {0};
	mach_msg((mach_msg_header_t *)lrbuf,
	         MACH_RCV_MSG | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
	         0, sizeof lrbuf, lrp, 2000, MACH_PORT_NULL);
	mach_msg_header_t *lrh = (mach_msg_header_t *)lrbuf;
	mach_msg_audit_trailer_t *ltr = (mach_msg_audit_trailer_t *)(lrbuf + ((lrh->msgh_size + 3) & ~3));
	audit_token_t ltok = ltr->msgh_audit;
	mach_port_destruct(mach_task_self(), lrp, 0, 0);
	uint8_t lout[32] = {0};
	uint64_t qLaunchd[25] = {ltok.val[5], ltok.val[7], (uint64_t)lout};
	errno = 0; int rQL = __mac_syscall("Quarantine", 182, qLaunchd); int eQL = errno;
	uint32_t lplat = 0;
	int rLPExt = syscall(SYS_proc_info_extended_id, 2, ltok.val[5], 30, 1, ltok.val[7], 0, &lplat, 4);

	uint64_t qBadVer[25] = {mytok.val[5], mytok.val[7] + 1, (uint64_t)out1};
	uint64_t qHiPid[25] = {(1ULL << 32) | mytok.val[5], mytok.val[7], (uint64_t)out1};
	uint64_t qNullOut[25] = {mytok.val[5], mytok.val[7], 0};
	uint64_t qUnmapOut[25] = {mytok.val[5], mytok.val[7], 0x1000};
	uint64_t qMissNull[25] = {999999, 1, 0};
	errno = 0; int rQNullArg = __mac_syscall("Quarantine", 182, NULL); int eQNullArg = errno;
	errno = 0; int rQBv = __mac_syscall("Quarantine", 182, qBadVer); int eQBv = errno;
	errno = 0; int rQHp = __mac_syscall("Quarantine", 182, qHiPid); int eQHp = errno;
	errno = 0; int rQNo = __mac_syscall("Quarantine", 182, qNullOut); int eQNo = errno;
	errno = 0; int rQUo = __mac_syscall("Quarantine", 182, qUnmapOut); int eQUo = errno;
	errno = 0; int rQMn = __mac_syscall("Quarantine", 182, qMissNull); int eQMn = errno;
	uint32_t *o1 = (uint32_t *)out1;
	printf("q182: w3_0=%d/valid=%d w3_ptr0=%d/same=%d/mut=%d child_inh=%d nullarg=%d/%d badver=%d/%d hipid=%d/%d nullout=%d/%d unmap=%d/%d missnull=%d/%d zomb=%d/%d launchd=%d/%d lplat=%d/%u\n",
	       rQ1, o1[1] == getuid() && o1[5] != 0, rQ2, memcmp(out1, out2, 32) == 0, q2Mut,
	       memcmp(out1, childResp, 32) == 0, rQNullArg, eQNullArg, rQBv, eQBv, rQHp, eQHp,
	       rQNo, eQNo, rQUo, eQUo, rQMn, eQMn, rQZomb, eQZomb, rQL, eQL, rLPExt, lplat);

	uint64_t sbRef = 1;
	uint64_t sbSelf[3] = {mytok.val[5], mytok.val[7], (uint64_t)&sbRef};
	uint64_t sbMiss[3] = {999999, 1, (uint64_t)&sbRef};
	errno = 0; int rSb1 = __mac_syscall("Sandbox", 28, sbSelf); int eSb1 = errno;
	errno = 0; int rSb2 = __mac_syscall("Sandbox", 28, sbMiss); int eSb2 = errno;
	errno = 0; int rSb29a = __mac_syscall("Sandbox", 29, &sbRef); int eSb29a = errno;
	errno = 0; int rSb29b = __mac_syscall("Sandbox", 29, NULL); int eSb29b = errno;
	errno = 0; int rGa0 = getaudit_addr(NULL, 0); int eGa0 = errno;
	errno = 0; int rGa48 = getaudit_addr(NULL, sizeof(auditinfo_addr_t)); int eGa48 = errno;
	printf("sb28_29_ga: self=%d/%d miss=%d/%d r29=%d/%d,%d/%d ga_null0=%d/%d ga_null48=%d/%d\n",
	       rSb1, eSb1, rSb2, eSb2, rSb29a, eSb29a, rSb29b, eSb29b, rGa0, eGa0, rGa48, eGa48);
	return 0;
}
