// Character devices allow negative offsets. Even -1 can be a success,
// distinguishable from a failure by the unchanged errno.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void seek(int fd, off_t offset, int whence) {
	errno = 0;
	off_t at = lseek(fd, offset, whence);
	printf(" %lld/%d", at, errno);
}

// The indirect syscall ABI passes the call number in x0. Observe carry
// directly for the same integer as both a valid offset and a negated errno.
static void indirect(int fd, int whence) {
	register int64_t x0 asm("x0") = 199, x1 asm("x1") = fd;
	register int64_t x2 asm("x2") = -EINVAL, x3 asm("x3") = whence, x16 asm("x16") = 0;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry), "+r"(x1)
	             : "r"(x2), "r"(x3), "r"(x16) : "cc", "memory");
	printf("indirect %lld carry %u\n", x0, carry);
}

static void device(const char *path) {
	int fd = open(path, O_RDONLY), other = dup(fd);
	if (other < 0) exit(1);
	printf("%s", path);
	seek(fd, -1, SEEK_SET);
	seek(other, 0, SEEK_CUR);
	seek(other, -21, SEEK_CUR);
	seek(fd, -9, SEEK_END);
	seek(fd, 1, SEEK_CUR);
	seek(other, 0, SEEK_CUR);
	seek(other, 9, SEEK_CUR);
	seek(fd, -1, SEEK_HOLE);
	seek(fd, -1, SEEK_DATA);
	seek(fd, -1, 99);
	puts("");
	close(other);
	close(fd);
}

int main(void) {
	device("/dev/null");
	device("/dev/zero");
	device("/dev/random");
	device("/dev/urandom");
	int fd = open("/dev/null", O_WRONLY);
	if (fd < 0) return 1;
	indirect(fd, SEEK_SET);
	indirect(fd, 99);
	printf("limits");
	seek(fd, INT64_MIN, SEEK_SET);
	seek(fd, -1, SEEK_CUR);
	seek(fd, INT64_MAX, SEEK_SET);
	seek(fd, 1, SEEK_CUR);
	seek(fd, 0, SEEK_CUR);
	printf("\nwrite");
	seek(fd, -5, SEEK_SET);
	if (write(fd, "ab", 2) != 2) return 1;
	seek(fd, 0, SEEK_CUR);
	close(fd);
	fd = open("/dev/zero", O_RDONLY);
	if (fd < 0) return 1;
	printf("\nread");
	seek(fd, -4, SEEK_SET);
	char bytes[3];
	if (read(fd, bytes, sizeof bytes) != sizeof bytes) return 1;
	seek(fd, 0, SEEK_CUR);
	close(fd);
	char path[1024];
	snprintf(path, sizeof path, "%s/devseek.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	if (fd < 0 || unlink(path)) return 1;
	printf("\nfile");
	seek(fd, -1, SEEK_SET);
	seek(fd, 0, SEEK_CUR);
	close(fd);
	seek(fd, -1, SEEK_SET);
	puts("");
	return 0;
}
