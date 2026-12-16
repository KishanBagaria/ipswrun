// How dyld hands the kernel a file's code signature: fcntl F_ADDFILESIGS_RETURN (97) and
// F_ADDFILESIGS_FOR_DYLD_SIM (83), of this program (signed by nobody, by the linker), of the
// system's dyld, of a pipe and a socket: what each answers, how far it says the signature covers,
// and whether the caller is then to be killed should a page turn out invalid (CS_KILL).
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CS_OPS_STATUS 0
#define CS_KILL 0x200
int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

// The arm64 slice's offset in the file and its signature's place in that.
static int signature(int fd, off_t *slice, uint32_t *off, uint32_t *size) {
	static char buf[65536];
	*slice = 0;
	if (pread(fd, buf, sizeof buf, 0) < 4096) return -1;
	if (*(uint32_t *)buf == FAT_CIGAM) {
		struct fat_header *h = (void *)buf;
		struct fat_arch *a = (void *)(h + 1);
		for (uint32_t i = 0; i < OSSwapBigToHostInt32(h->nfat_arch); i++)
			if (OSSwapBigToHostInt32(a[i].cputype) == CPU_TYPE_ARM64) *slice = OSSwapBigToHostInt32(a[i].offset);
		if (pread(fd, buf, sizeof buf, *slice) < 4096) return -1;
	}
	struct mach_header_64 *mh = (void *)buf;
	if (mh->magic != MH_MAGIC_64) return -1;
	struct load_command *lc = (void *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (void *)((char *)lc + lc->cmdsize))
		if (lc->cmd == LC_CODE_SIGNATURE) {
			struct linkedit_data_command *l = (void *)lc;
			*off = l->dataoff, *size = l->datasize;
			return 0;
		}
	return -1;
}

// Where the signature's first code directory says it covers to, rounded up to its hash page.
static long long covered(int fd, off_t slice, uint32_t off, uint32_t size) {
	static unsigned char blob[1 << 20];
	if (size > sizeof blob || pread(fd, blob, size, slice + off) != size) return -1;
	uint32_t count = OSReadBigInt32(blob, 8);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t slot = OSReadBigInt32(blob, 12 + 8 * i), at = OSReadBigInt32(blob, 16 + 8 * i);
		if (slot != 0) continue;
		unsigned char *cd = blob + at;
		long long limit = OSReadBigInt32(cd, 32), page = 1LL << cd[39];
		if (OSReadBigInt32(cd, 8) >= 0x20300 && OSReadBigInt64(cd, 56)) limit = OSReadBigInt64(cd, 56);
		return (limit + page - 1) / page * page;
	}
	return -1;
}

static void add(const char *what, int fd, int cmd, int file) {
	off_t slice = 0;
	uint32_t off = 0, size = 0;
	if (file && signature(fd, &slice, &off, &size) != 0) {
		printf("%s: no signature\n", what);
		return;
	}
	fsignatures_t fs = {.fs_file_start = slice, .fs_blob_start = (void *)(uintptr_t)off, .fs_blob_size = size};
	errno = 0;
	int r = fcntl(fd, cmd, &fs);
	int failed = errno;
	uint32_t flags = 0;
	csops(getpid(), CS_OPS_STATUS, &flags, sizeof flags);
	printf("%s, %d: %d%s%s", what, cmd, r, r < 0 ? " " : "", r < 0 ? strerror(failed) : "");
	if (r == 0) {
		printf("; covers the code limit to its hash page %d", fs.fs_file_start == covered(fd, slice, off, size));
	} else if (fs.fs_file_start != slice) {
		printf("; first field changed");
	}
	printf("; CS_KILL %d\n", !!(flags & CS_KILL));
}

int main(int argc, char **argv) {
	int self = open(argv[0], O_RDONLY);
	int dyld = open("/usr/lib/dyld", O_RDONLY);
	int p[2];
	pipe(p);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	add("itself", self, 97, 1);
	add("dyld", dyld, 97, 1);
	add("a pipe", p[0], 97, 0);
	add("a socket", s, 83, 0);
	add("itself", self, 83, 1);
	add("dyld", dyld, 83, 1);
	return 0;
}
