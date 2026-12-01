// What the kernel says of one process (proc_pidinfo), which ps and Activity Monitor ask after
// they have the list: of this process, of a copy of it, of one that has ended, and of launchd,
// which is root's and says less of itself to a user. It prints the same natively on a Mac as
// under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int size);
extern int proc_pidfdinfo(int pid, int fd, int flavor, void *buffer, int size);
extern int proc_pidpath(int pid, void *buffer, uint32_t size);

#ifndef PROC_PIDREGIONPATHINFO2
#define PROC_PIDREGIONPATHINFO2 22
#endif

static const char *whose(uint32_t pid) { return pid == (uint32_t)getpid() ? "this process" : pid == (uint32_t)getppid() ? "this one's parent" : pid == 1 ? "launchd" : pid == 0 ? "none" : "another"; }

static void said(const char *what, pid_t pid) {
	struct proc_bsdinfo b;
	memset(&b, 0, sizeof b);
	errno = 0;
	int r = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &b, sizeof b);
	if (r <= 0)
		printf("%s: %d (%s)\n", what, r, strerror(errno));
	else
		printf("%s: %d bytes; a 64-bit process %d, has become a program %d, state %d, its pid %d, its parent %s, user %d and group %d its caller's, called \"%s\" and \"%s\", in %s group, on a terminal %d, at "
		       "priority %d, started at some time %d\n",
		       what, r, (b.pbi_flags & PROC_FLAG_LP64) != 0, (b.pbi_flags & PROC_FLAG_EXEC) != 0, b.pbi_status, b.pbi_pid == (uint32_t)pid, whose(b.pbi_ppid),
		       b.pbi_uid == getuid() && b.pbi_ruid == getuid() && b.pbi_svuid == getuid(), b.pbi_gid == getgid() && b.pbi_rgid == getgid() && b.pbi_svgid == getgid(), b.pbi_comm, b.pbi_name,
		       b.pbi_pgid == (uint32_t)getpgrp() ? "this process's" : b.pbi_pgid == (uint32_t)pid ? "its own" : "another", b.e_tdev != 0xFFFFFFFF, b.pbi_nice, b.pbi_start_tvsec > 1000000000);
	struct proc_bsdshortinfo s;
	memset(&s, 0, sizeof s);
	errno = 0;
	r = proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &s, sizeof s);
	if (r <= 0)
		printf("   in short: %d (%s)", r, strerror(errno));
	else
		printf("   in short: %d bytes; a 64-bit process %d, has become a program %d, state %d, its parent %s, called \"%s\", user %d, in %s group", r, (s.pbsi_flags & PROC_FLAG_LP64) != 0,
		       (s.pbsi_flags & PROC_FLAG_EXEC) != 0, s.pbsi_status, whose(s.pbsi_ppid), s.pbsi_comm, s.pbsi_uid, s.pbsi_pgid == (uint32_t)getpgrp() ? "this process's" : s.pbsi_pgid == (uint32_t)pid ? "its own" : "another");
	char path[4096] = "", arch[16];
	errno = 0;
	r = proc_pidpath(pid, path, sizeof path);
	// Where the program is is the host's to say for a guest; launchd's is the release's.
	printf("; its program: %s", r <= 0 ? strerror(errno) : pid == 1 ? path : path[0] == '/' ? "a whole path" : path);
	errno = 0;
	r = proc_pidinfo(pid, 19, 0, arch, 12); // PROC_PIDARCHINFO, with room for more than it is
	printf("; its architecture: %d%s%s\n", r, r > 0 ? "" : " ", r > 0 ? "" : strerror(errno));
}

// What file a part of a process's memory is of (flavor 31, PROC_PIDREGIONPATH: where the region
// begins, how long it is, and the file's path), which an older dyld asks of where it is itself.
static void region(const char *what, uint64_t address, int room) {
	struct {
		uint64_t begins, length;
		char path[1024];
	} r;
	memset(&r, 0, sizeof r);
	errno = 0;
	int n = proc_pidinfo(getpid(), 31, address, &r, room);
	if (n <= 0)
		printf("%s: %d (%s)\n", what, n, strerror(errno));
	else
		printf("%s: %d bytes; the region begins %s, is whole pages %d, and is of a file with a whole path %d\n", what, n, r.begins == address ? "there" : r.begins < address ? "below" : "above",
		       r.length > 0 && r.length % 16384 == 0, r.path[0] == '/');
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("a struct proc_bsdinfo is %zu bytes, and the short one %zu\n", sizeof(struct proc_bsdinfo), sizeof(struct proc_bsdshortinfo));
	said("this process", getpid());
	setpriority(PRIO_PROCESS, 0, 5);
	said("made nicer by 5", getpid());
	pid_t copy = fork();
	if (copy == 0)
		for (;;)
			pause();
	said("a copy of it", copy);
	kill(copy, SIGKILL);
	usleep(100000);
	said("ended, and not waited for", copy);
	waitpid(copy, NULL, 0);
	said("waited for", copy);
	said("launchd", 1);
	said("no process", 99999);
	unsigned char both[192], full[136], unique[56];
	memset(both, 0, sizeof both);
	int got = proc_pidinfo(getpid(), 18, 1, both, 192); // PROC_PIDBSDINFOWITHUNIQID, as logd asks of who logs
	proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, full, 136);
	proc_pidinfo(getpid(), 17, 0, unique, 56);
	printf("the full record and the unique one at once: %d bytes, the one after the other %d", got, !memcmp(both, full, 136) && !memcmp(both + 136, unique, 56));
	errno = 0;
	printf("; with too little room: %d (%s)", proc_pidinfo(getpid(), 18, 1, both, 191), strerror(errno));
	errno = 0;
	printf("; of launchd: %d (%s)\n", proc_pidinfo(1, 18, 1, both, 192), strerror(errno));
	int local = 0;
	region("the memory this program's code is in", (uint64_t)(uintptr_t)&main, 1040);
	region("with more room than it takes", (uint64_t)(uintptr_t)&main, 2000);
	region("with too little", (uint64_t)(uintptr_t)&main, 1039);
	region("the stack, which is of no file", (uint64_t)(uintptr_t)&local, 1040);
	region("a library of the shared cache", (uint64_t)(uintptr_t)&printf, 1040);

	// PROC_PIDVNODEPATHINFO (flavor 9): cwd and root vnode info.
	struct proc_vnodepathinfo vpi;
	memset(&vpi, 0xaa, sizeof vpi);
	errno = 0;
	got = proc_pidinfo(getpid(), PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof vpi);
	printf("vnode path info: %d bytes, cwd type %d with whole path %d, rdir empty %d", got, vpi.pvi_cdir.vip_vi.vi_type, vpi.pvi_cdir.vip_path[0] == '/',
	       vpi.pvi_rdir.vip_vi.vi_type == 0 && vpi.pvi_rdir.vip_path[0] == '\0');
	errno = 0;
	printf("; small: %d (%s)", proc_pidinfo(getpid(), PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof vpi - 1), strerror(errno));
	errno = 0;
	printf("; launchd: %d (%s)\n", proc_pidinfo(1, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof vpi), strerror(errno));

	// PROC_PIDLISTFILEPORTS (flavor 14): count and validation.
	struct proc_fileportinfo fps[4];
	errno = 0;
	int fp0 = proc_pidinfo(getpid(), PROC_PIDLISTFILEPORTS, 0, NULL, 0);
	errno = 0;
	int fp_small = proc_pidinfo(getpid(), PROC_PIDLISTFILEPORTS, 0, fps, 4);
	int fp_small_err = errno;
	errno = 0;
	int fp_buf = proc_pidinfo(getpid(), PROC_PIDLISTFILEPORTS, 0, fps, sizeof fps);
	errno = 0;
	int fp_ld = proc_pidinfo(1, PROC_PIDLISTFILEPORTS, 0, NULL, 0);
	printf("fileports: null %d, small %d (%s), buf %d, launchd %d (%s)\n", fp0, fp_small, strerror(fp_small_err), fp_buf, fp_ld, strerror(errno));

	// PROC_PIDREGIONPATHINFO2 (flavor 22): iterate mapped vnodes.
	struct proc_regionwithpathinfo rpi;
	uint64_t raddr = 0;
	int found_dyld = 0, rcount = 0;
	while (rcount < 64) {
		memset(&rpi, 0, sizeof rpi);
		errno = 0;
		got = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO2, raddr, &rpi, sizeof rpi);
		if (got <= 0)
			break;
		if (strcmp(rpi.prp_vip.vip_path, "/usr/lib/dyld") == 0)
			found_dyld = 1;
		raddr = rpi.prp_prinfo.pri_address + rpi.prp_prinfo.pri_size;
		rcount++;
	}
	int end_err = errno;
	errno = 0;
	int r2_small = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO2, 0, &rpi, sizeof rpi - 1);
	int r2_small_err = errno;
	errno = 0;
	int r2_ld = proc_pidinfo(1, PROC_PIDREGIONPATHINFO2, 0, &rpi, sizeof rpi);
	printf("region path info 2: saw regions %d, saw dyld %d, ended with (%s); small %d (%s); launchd %d (%s)\n", rcount > 0, found_dyld, strerror(end_err), r2_small, strerror(r2_small_err), r2_ld, strerror(errno));

	// PROC_INFO_CALL_PIDFDINFO: flavors 2 (vnode path) and 6 (pipe).
	const char *home = getenv("HOME");
	char fpath[256];
	snprintf(fpath, sizeof fpath, "%s/procinfo_fd_%d", home && home[0] ? home : "/tmp", getpid());
	int fd = open(fpath, O_RDWR | O_CREAT | O_TRUNC, 0600);
	write(fd, "hello world", 11);
	lseek(fd, 5, SEEK_SET);
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	int fd_dup = dup(fd);
	struct vnode_fdinfowithpath vfi;
	memset(&vfi, 0, sizeof vfi);
	errno = 0;
	got = proc_pidfdinfo(getpid(), fd, PROC_PIDFDVNODEPATHINFO, &vfi, sizeof vfi);
	printf("fd vnode info: %d bytes, flags %#x, status %#x, off %lld, type %d, vtype %d, size %lld, whole path %d", got, vfi.pfi.fi_openflags, vfi.pfi.fi_status, (long long)vfi.pfi.fi_offset, vfi.pfi.fi_type,
	       vfi.pvip.vip_vi.vi_type, (long long)vfi.pvip.vip_vi.vi_stat.vst_size, vfi.pvip.vip_path[0] == '/');
	int fd_null = open("/dev/null", O_RDWR);
	memset(&vfi, 0, sizeof vfi);
	got = proc_pidfdinfo(getpid(), fd_null, PROC_PIDFDVNODEPATHINFO, &vfi, sizeof vfi);
	printf("; /dev/null: %d bytes, vtype %d, path \"%s\"\n", got, vfi.pvip.vip_vi.vi_type, vfi.pvip.vip_path);

	int pfd[2];
	pipe(pfd);
	write(pfd[1], "abc", 3);
	struct pipe_fdinfo p0, p1;
	memset(&p0, 0, sizeof p0);
	memset(&p1, 0, sizeof p1);
	int r0 = proc_pidfdinfo(getpid(), pfd[0], PROC_PIDFDPIPEINFO, &p0, sizeof p0);
	int r1 = proc_pidfdinfo(getpid(), pfd[1], PROC_PIDFDPIPEINFO, &p1, sizeof p1);
	printf("fd pipe info: %d/%d bytes, flags %#x/%#x, linked %d, size %lld, blksize %d, mode %#o\n", r0, r1, p0.pfi.fi_openflags, p1.pfi.fi_openflags,
	       p0.pipeinfo.pipe_handle != 0 && p0.pipeinfo.pipe_handle == p1.pipeinfo.pipe_peerhandle && p1.pipeinfo.pipe_handle == p0.pipeinfo.pipe_peerhandle, (long long)p0.pipeinfo.pipe_stat.vst_size,
	       p0.pipeinfo.pipe_stat.vst_blksize, p0.pipeinfo.pipe_stat.vst_mode);
	errno = 0;
	int bad_v = proc_pidfdinfo(getpid(), pfd[0], PROC_PIDFDVNODEPATHINFO, &vfi, sizeof vfi);
	int bad_v_err = errno;
	errno = 0;
	int bad_p = proc_pidfdinfo(getpid(), fd, PROC_PIDFDPIPEINFO, &p0, sizeof p0);
	int bad_p_err = errno;
	errno = 0;
	int bad_ld = proc_pidfdinfo(1, 0, PROC_PIDFDVNODEPATHINFO, &vfi, sizeof vfi);
	printf("fd info errors: pipe-as-vnode %d (%s), file-as-pipe %d (%s), launchd %d (%s)\n", bad_v, strerror(bad_v_err), bad_p, strerror(bad_p_err), bad_ld, strerror(errno));

	close(pfd[0]);
	close(pfd[1]);
	close(fd_null);
	close(fd_dup);
	close(fd);
	unlink(fpath);
	return 0;
}
