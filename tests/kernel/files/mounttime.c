// When a volume was mounted and last unmounted, which Spotlight and fseventsd ask of a file's
// volume (SPOTLIGHT_IOC_GET_MOUNT_TIME and SPOTLIGHT_IOC_GET_LAST_MTIME), told as how they stand
// to the boot time and to each other, which stays the same from boot to boot. The data volume
// is mounted a second after the boot without FileVault, and when it is unlocked with it.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioccom.h>
#include <sys/sysctl.h>
#include <sys/time.h>

int fsctl(const char *, unsigned long, void *, unsigned int);

#define MOUNT_TIME _IOR('h', 18, uint32_t)
#define LAST_UNMOUNT _IOR('h', 19, uint32_t)

static int ask(const char *path, unsigned long cmd, uint32_t *value, unsigned options) {
	*value = 0xdeadbeef;
	return fsctl(path, cmd, value, options) < 0 ? errno : 0;
}

int main(void) {
	struct timeval boot;
	size_t size = sizeof boot;
	if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0)) return 1;
	const char *home = getenv("HOME");
	if (!home) return 1;
	uint32_t sys, data, sysgone, datagone, v;
	int e1 = ask("/System/Library", MOUNT_TIME, &sys, 0), e2 = ask(home, MOUNT_TIME, &data, 0);
	printf("mounted: the system volume %d, at the boot's second %d; the data volume %d, not before the system volume %d\n",
	       e1, sys == (uint32_t)boot.tv_sec, e2, data >= sys);
	e1 = ask("/System/Library", LAST_UNMOUNT, &sysgone, 0), e2 = ask(home, LAST_UNMOUNT, &datagone, 0);
	printf("last unmounted: the system volume %d, never %d; the data volume %d, before it was mounted %d\n", e1,
	       sysgone == 0, e2, datagone != 0 && datagone <= data);
	unsigned long cmds[] = {MOUNT_TIME, LAST_UNMOUNT};
	for (int i = 0; i < 2; i++) {
		printf("%s: nowhere to put it %d; /dev %d; /dev/null %d; option 1 %d, the same %d\n", i ? "last unmounted" : "mounted",
		       fsctl(home, cmds[i], NULL, 0) < 0 ? errno : 0, ask("/dev", cmds[i], &v, 0), ask("/dev/null", cmds[i], &v, 0),
		       ask(home, cmds[i], &v, 1), v == (i ? datagone : data));
	}
	return 0;
}
