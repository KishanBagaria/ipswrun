// Read-only nfssvc queries. No server control, reset or export changes.
// An unprivileged caller is rejected before XNU reads the iovec pair.
#include <stdint.h>
#include <stdio.h>
#include <sys/uio.h>

static int query(int flag, void *iov) {
	register int64_t x0 asm("x0") = flag, x16 asm("x16") = 155;
	register void *x1 asm("x1") = iov;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry), "+r"(x1)
	             : "r"(x16) : "cc", "memory");
	return carry ? (int)x0 : 0;
}

int main(void) {
	// NXA_CHECK only asks whether a path is exportable.
	struct {
		uint32_t fsid, id;
		const char *path, *subpath;
		uint32_t flags, count;
		void *nets;
	} check = {.flags = 0x10};
	printf("check null %d", query(0x200, &check));
	check.path = "/nonexistent-nfs-volume";
	printf(" missing %d", query(0x200, &check));
	check.path = "/usr/bin";
	printf(" nonroot %d\n", query(0x200, &check));
	const int flags[] = {0x10, 0x20, 0x40};
	const size_t sizes[] = {12, 8, 4};
	for (int i = 0; i < 3; i++) {
		int flag = flags[i];
		uint32_t out[4] = {~0u, ~0u, ~0u, ~0u};
		uint64_t size = UINT64_MAX;
		struct iovec pair[2] = {{NULL, 0}, {&size, sizeof size}};
		printf("flag %#x null %d", flag, query(flag, NULL));
		int error = query(flag, pair);
		printf(" size %d/%llx", error, size);
		pair[0].iov_base = out;
		pair[0].iov_len = sizes[i] - 1;
		size = UINT64_MAX;
		error = query(flag, pair);
		printf(" short %d/%llx", error, size);
		pair[0].iov_len = sizeof out;
		size = UINT64_MAX;
		error = query(flag, pair);
		printf(" full %d/%llx words %x %x %x %x\n", error, size, out[0], out[1], out[2], out[3]);
	}
	return 0;
}
