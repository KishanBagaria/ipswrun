// proc_info_extended_id masks the two comparison bits for PIDINFO.
// PIDRUSAGE ignores the identifier but still rejects the combined flags.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

extern int __proc_info_extended_id(int, int, int, uint32_t, uint64_t, uint64_t, void *, int);

static int query(int call, int pid, int flavor, uint32_t flags, uint64_t id, int size) {
	uint64_t data[512] = {0};
	int n = __proc_info_extended_id(call, pid, flavor, flags, id, 0, data, size);
	return n < 0 ? -errno : n;
}

int main(void) {
	uint32_t flags[] = {0, 1, 2, 3, 4, 5, 6, 7, 0x80000000, 0xffffffff};
	for (int i = 0; i < sizeof flags / sizeof *flags; i++) {
		uint32_t f = flags[i];
		printf("%x kernel %d %d self %d usage %d\n", f,
		    query(2, 0, 17, f, 0, 56), query(2, 0, 17, f, 1, 56),
		    query(2, getpid(), 17, f, UINT64_MAX, 56),
		    query(9, getpid(), 0, f, UINT64_MAX, 96));
	}
	printf("empty queue short %d unsigned task %d\n", query(2, getpid(), 27, 0, 0, 4),
	    query(2, getpid(), 4, 0, 0, -1));
	printf("short %d %d %d\n", query(2, 0, 17, 1, 1, 55), query(2, 0, 17, 2, 0, 55),
	    query(2, 0, 30, 1, 1, 3));
	// Force ESRCH after the size check without copying process data.
	struct { int flavor, minimum; } cases[] = {
		{1,8}, {2,232}, {3,136}, {4,96}, {9,2352}, {11,1024}, {12,16},
		{13,64}, {14,8}, {17,56}, {18,192}, {19,8}, {20,40}, {22,1272},
		{27,8}, {30,4}, {31,1040},
	};
	for (int i = 0; i < sizeof cases / sizeof *cases; i++) {
		int f = cases[i].flavor, n = cases[i].minimum;
		printf("flavor %d short %d full %d unsigned %d\n", f,
		    query(2, getpid(), f, 1, UINT64_MAX, n-1),
		    query(2, getpid(), f, 1, UINT64_MAX, n), query(2, getpid(), f, 1, UINT64_MAX, -1));
	}
	printf("path %d %d\n", query(2, getpid(), 11, 1, UINT64_MAX, 4096),
	    query(2, getpid(), 11, 1, UINT64_MAX, 4097));
	return 0;
}
