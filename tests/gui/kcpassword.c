// Writes /etc/kcpassword, the file loginwindow reads the automatic login's password from, as
// `sysadminctl -autologin set` would if it could here (limits.md, Login): the password and its
// NUL, XORed with loginwindow's 11-byte key, padded to a multiple of 12 bytes, owned by root, 0600.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	static const unsigned char key[] = {0x7d, 0x89, 0x52, 0x23, 0xd2, 0xbc, 0xdd, 0xea, 0xa3, 0xb9, 0x1f};
	const char *pw = argc > 1 ? argv[1] : "";
	size_t n = strlen(pw) + 1, len = (n + 11) / 12 * 12;
	unsigned char buf[256] = {0};
	if (len > sizeof buf)
		return 2;
	memcpy(buf, pw, n);
	for (size_t i = 0; i < len; i++)
		buf[i] ^= key[i % sizeof key];
	int fd = open("/etc/kcpassword", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, buf, len) != (ssize_t)len || fchown(fd, 0, 0) || close(fd)) {
		perror("/etc/kcpassword");
		return 1;
	}
	return 0;
}
