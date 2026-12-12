// Compare only the caller's real, effective and saved IDs. No changes
// to this process's credentials are required.
#include <stdint.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <unistd.h>

extern int proc_pidinfo(int, int, uint64_t, void *, int);
#if __has_include(<sys/proc_info.h>)
#include <sys/proc_info.h>
#else
// iOS omits the libproc header. Keep just the fields under test.
enum { PROC_PIDTBSDINFO = 3, PROC_PIDT_SHORTBSDINFO = 13 };
struct proc_bsdinfo {
	uint32_t prefix[5], pbi_uid, pbi_gid, pbi_ruid, pbi_rgid, pbi_svuid, pbi_svgid, rest[23];
};
struct proc_bsdshortinfo {
	uint32_t prefix[9], pbsi_uid, pbsi_gid, pbsi_ruid, pbsi_rgid, pbsi_svuid, pbsi_svgid, rest;
};
#endif

int main(void) {
	int pid = getpid();
	int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	struct kinfo_proc k;
	size_t bytes = sizeof k;
	if (sysctl(mib, 4, &k, &bytes, NULL, 0) || bytes != sizeof k) return 1;
	struct proc_bsdinfo b;
	struct proc_bsdshortinfo s;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &b, sizeof b) != sizeof b) return 2;
	if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &s, sizeof s) != sizeof s) return 3;
	printf("effective uid %d gid %d\n",
	    geteuid() == k.kp_eproc.e_ucred.cr_uid && b.pbi_uid == geteuid() && s.pbsi_uid == geteuid(),
	    k.kp_eproc.e_ucred.cr_ngroups > 0 && k.kp_eproc.e_ucred.cr_groups[0] == getegid() &&
	    b.pbi_gid == getegid() && s.pbsi_gid == getegid());
	printf("real uid %d gid %d\n",
	    getuid() == k.kp_eproc.e_pcred.p_ruid && b.pbi_ruid == getuid() && s.pbsi_ruid == getuid(),
	    getgid() == k.kp_eproc.e_pcred.p_rgid && b.pbi_rgid == getgid() && s.pbsi_rgid == getgid());
	printf("saved uid %d gid %d\n",
	    k.kp_eproc.e_pcred.p_svuid == b.pbi_svuid && b.pbi_svuid == s.pbsi_svuid,
	    k.kp_eproc.e_pcred.p_svgid == b.pbi_svgid && b.pbi_svgid == s.pbsi_svgid);
	return 0;
}
