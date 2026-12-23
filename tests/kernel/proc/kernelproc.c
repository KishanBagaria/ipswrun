// What proc_pidinfo says of the kernel's own process (0) to root: its record, alone and with its
// unique numbers, and whether it started as the machine did.
#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

int main(void) {
	int flavors[] = {PROC_PIDTBSDINFO, 18};
	for (int i = 0; i < 2; i++) {
		struct { struct proc_bsdinfo b; uint64_t unique[7]; } r;
		memset(&r, 0xaa, sizeof r);
		errno = 0;
		int n = proc_pidinfo(0, flavors[i], 0, &r, sizeof r);
		printf("flavor %d: %d errno %d\n", flavors[i], n, errno);
		if (n <= 0) continue;
		printf("  flags %#x status %u xstatus %u pid %u ppid %u uid %u gid %u ruid %u rgid %u svuid %u svgid %u rfu %u\n",
			r.b.pbi_flags, r.b.pbi_status, r.b.pbi_xstatus, r.b.pbi_pid, r.b.pbi_ppid, r.b.pbi_uid, r.b.pbi_gid,
			r.b.pbi_ruid, r.b.pbi_rgid, r.b.pbi_svuid, r.b.pbi_svgid, r.b.rfu_1);
		printf("  %.16s %.32s files %u pgid %u pjobc %u tdev %#x tpgid %u nice %d\n", r.b.pbi_comm, r.b.pbi_name,
			r.b.pbi_nfiles, r.b.pbi_pgid, r.b.pbi_pjobc, r.b.e_tdev, r.b.e_tpgid, r.b.pbi_nice);
		struct timeval boot;
		size_t size = sizeof boot;
		sysctlbyname("kern.boottime", &boot, &size, 0, 0);
		int64_t before = (int64_t)(boot.tv_sec - r.b.pbi_start_tvsec) * 1000000 + boot.tv_usec - (int64_t)r.b.pbi_start_tvusec;
		printf("  started as the machine did, or up to a second before: %s\n", before >= 0 && before < 1000000 ? "yes" : "no");
		if (n > (int)sizeof r.b)
			for (int k = 0; k < 7; k++) printf("  %#llx%s", r.unique[k], k == 6 ? "\n" : "");
	}
	return 0;
}
