// Ask sysctl.name2oid directly so libc cannot adjust the buffer length.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

static void query(const char *label, char *name, size_t length, int output, int size, size_t room) {
	int mib[] = {0, 3}, oid[CTL_MAXNAME];
	memset(oid, 0x55, sizeof oid);
	int rc = sysctl(mib, 2, output ? oid : NULL, size ? &room : NULL, name, length);
	int error = rc ? errno : 0;
	int unchanged = oid[0] == 0x55555555 && oid[1] == 0x55555555;
	printf("%s: errno %d length %zu unchanged %d", label, error, room, unchanged);
	if (!rc && output && size && room == 2 * sizeof(int)) {
		char text[64];
		size_t n = sizeof text;
		if (!sysctl(oid, 2, text, &n, NULL, 0))
			printf(" value %s", text);
	}
	putchar('\n');
}

int main(void) {
	char name[1024] = "kern.ostype";
	size_t n = strlen(name);
	query("size", name, n, 0, 1, 0);
	query("discard", name, n, 0, 0, 0);
	query("no length", name, n, 1, 0, 0);
	query("zero", name, n, 1, 1, 0);
	query("short", name, n, 1, 1, 7);
	query("exact", name, n, 1, 1, 8);
	query("empty", name, 0, 1, 1, 8);
	query("null", NULL, n, 1, 1, 8);
	query("embedded NUL", "kern.ostype\0more", n + 5, 1, 1, 8);
	query("trailing dot", "kern.ostype.", n + 1, 1, 1, 8);
	query("two dots", "kern.ostype..", n + 2, 1, 1, 8);
	query("limit minus one", name, sizeof name - 1, 1, 1, 8);
	query("limit", name, sizeof name, 1, 1, 8);
	return 0;
}
