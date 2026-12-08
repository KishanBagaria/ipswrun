// Calls a kernel keeps for those it trusts, asked by a user it does not, and calls it keeps the
// numbers of and no longer does anything in: what each says, whatever it is given. With them
// the calls for the labels of the kernel's policies, of which a Mac's have none to say; revoke,
// unmount and the copyfile no volume does, as far as a user gets with them. It prints the same
// natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static volatile int nocall;

static void onsys(int sig) { nocall++; }

static const char *said(long r) {
	static char text[8][80];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 80, "-1 (%s)%s", strerror(errno), nocall ? ", and SIGSYS" : "");
	else
		snprintf(t, 80, "%ld%s", r, nocall ? ", and SIGSYS" : "");
	nocall = 0;
	return t;
}

struct mac {
	size_t length;
	char *names;
};

static unsigned char buf[4096];

int main(void) {
	char dir[1024], names[1024];
	snprintf(dir, sizeof dir, "%s/gated.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	if (mkdir(dir, 0700) || chdir(dir))
		return 1;
	signal(SIGSYS, onsys);
	int fd = open("file", O_CREAT | O_RDWR, 0640);
	write(fd, "hello", 5);
	close(open("other", O_CREAT | O_RDWR, 0640));
	close(open("secret", O_CREAT, 0));
	mkdir("dir", 0755);
	symlink("file", "link");
	int dfd = open("dir", O_RDONLY), root = open("/", O_RDONLY);
	unsigned long id = 0, size = 8;

	// Refused whoever asks.
	printf("undelete: %s, of nothing: %s, of nowhere: %s\n", said(syscall(205, "file")), said(syscall(205, "nothing")), said(syscall(205, 0)));
	printf("coalition: to make one: %s, to end one: %s, to reap one: %s, to do what there is not: %s, nowhere: %s\n", said(syscall(458, 0, &id, 0)),
	       said(syscall(458, 1, &id, 0)), said(syscall(458, 2, &id, 0)), said(syscall(458, 9, &id, 0)), said(syscall(458, 0, 0, 0)));
	printf("usrctl: %s, %s\n", said(syscall(445, 0)), said(syscall(445, 1)));
	printf("pivot_root: %s, of nowhere: %s\n", said(syscall(537, "dir", "dir")), said(syscall(537, 0, 0)));

	// Refused a user.
	printf("system_override: %s, %s\n", said(syscall(454, 0, 0)), said(syscall(454, 0, 1)));
	printf("proc_trace_log: %s\n", said(syscall(477, getpid(), 0)));
	printf("fs_snapshot: to make one: %s, to do what there is not: %s\n", said(syscall(518, 1, root, "x", 0, 0, 0)), said(syscall(518, 99, fd, "x", 0, 0, 0)));
	printf("stack_snapshot_with_config: %s\n", said(syscall(491, 1, buf, 16)));
	printf("microstackshot: %s\n", said(syscall(492, buf, 4096, 1)));
	printf("grab_pgo_data: %s\n", said(syscall(493, 0, 0, buf, 4096)));
	printf("tracker_action: %s\n", said(syscall(546, 0, buf, 16)));
	printf("graftdmg: %s\n", said(syscall(549, fd, "dir", 1, buf)));
	printf("ungraftdmg: %s\n", said(syscall(555, "dir", 0)));
	printf("kas_info: %s, %s, of what there is not: %s, to nowhere: %s\n", said(syscall(439, 0, &id, &size)), said(syscall(439, 1, &id, &size)),
	       said(syscall(439, 9, &id, &size)), said(syscall(439, 0, 0, 0)));
	printf("audit: %s, of nothing: %s\n", said(syscall(350, buf, 10)), said(syscall(350, 0, 0)));
	printf("auditctl: %s, of nowhere: %s\n", said(syscall(359, "file")), said(syscall(359, 0)));
	printf("getfh: %s, of nothing: %s\n", said(syscall(161, "file", buf)), said(syscall(161, "nothing", buf)));
	printf("fhopen: %s, of nowhere: %s\n", said(syscall(248, buf, 0)), said(syscall(248, 0, 0)));
	printf("proc_uuid_policy: %s, %s\n", said(syscall(452, 0, buf, 16, 0)), said(syscall(452, 1, buf, 16, 1)));
	printf("coalition_ledger: %s\n", said(syscall(532, 0, &id, buf, &size)));
	printf("socket_delegate: for itself: %s, for launchd: %s, of a kind there is not: %s\n", said(syscall(450, AF_INET, SOCK_DGRAM, 0, getpid())),
	       said(syscall(450, AF_INET, SOCK_DGRAM, 0, 1)), said(syscall(450, 99, SOCK_DGRAM, 0, getpid())));
	printf("settid_with_pid: of itself: %s, back: %s, of launchd: %s, of no process: %s\n", said(syscall(311, getpid(), 1)), said(syscall(311, getpid(), 0)),
	       said(syscall(311, 1, 1)), said(syscall(311, 99999, 1)));

	// No call at all, and calls that do nothing any more.
	printf("pid_hibernate: %s\n", said(syscall(435, 99999)));
	printf("pid_hibernate of all: %s\n", said(syscall(435, -1)));
	for (int given = 0; given < 2; given++) {
		long lock = given ? (long)buf : 0;
		int v = given ? 0x12345 : 0;
		printf("psynch_rw_longrdlock: %s, yieldwrlock: %s, downgrade: %s, upgrade: %s, unlock2: %s\n", said(syscall(297, lock, v, v, v, v)),
		       said(syscall(298, lock, v, v, v, v)), said(syscall(299, lock, v, v, v, v)), said(syscall(300, lock, v, v, v, v)), said(syscall(309, lock, v, v, v, v)));
	}
	printf("peeloff: %s, of no descriptor: %s\n", said(syscall(449, fd, 0)), said(syscall(449, -1, -1)));
	unsigned pages = 0xaaaaaaaa;
	printf("vm_pressure_monitor without waiting: %s", said(syscall(296, 0, 0, &pages)));
	printf(", pages reclaimed %s, to nowhere: %s\n", pages != 0xaaaaaaaa ? "said" : "NOT said", said(syscall(296, 0, 1, 0)));

	// revoke, unmount and copyfile.
	printf("revoke: of a file: %s, of a directory: %s, of nothing: %s, of /dev/null: %s, of nowhere: %s\n", said(syscall(56, "file")), said(syscall(56, "dir")),
	       said(syscall(56, "nothing")), said(syscall(56, "/dev/null")), said(syscall(56, 0)));
	printf("unmount: of a directory: %s, of a file: %s, of nothing: %s, of the root: %s, of /dev: %s, of nowhere: %s\n", said(syscall(159, "dir", 0)),
	       said(syscall(159, "file", 0)), said(syscall(159, "nothing", 0)), said(syscall(159, "/", 0)), said(syscall(159, "/dev", 0)), said(syscall(159, 0, 0)));
	printf("funmount: of a file: %s, of a directory: %s, of the root: %s, of no descriptor: %s\n", said(syscall(164, fd, 0)), said(syscall(164, dfd, 0)),
	       said(syscall(164, root, 0)), said(syscall(164, 99, 0)));
	printf("copyfile: to a new name: %s, to a name taken: %s, replacing it: %s, of nothing: %s\n", said(syscall(227, "file", "new", 0, 0)),
	       said(syscall(227, "file", "other", 0, 0)), said(syscall(227, "file", "other", 0, 1)), said(syscall(227, "nothing", "new", 0, 0)));
	printf("copyfile: of a directory: %s, onto one: %s, replacing it: %s, into none: %s\n", said(syscall(227, "dir", "new", 0, 0)), said(syscall(227, "file", "dir", 0, 0)),
	       said(syscall(227, "file", "dir", 0, 1)), said(syscall(227, "file", "nodir/new", 0, 0)));
	printf("copyfile: of what may not be read: %s, onto itself: %s, of a link: %s, of /dev/null: %s, with flags 2: %s, 4: %s\n", said(syscall(227, "secret", "new", 0, 0)),
	       said(syscall(227, "file", "file", 0, 1)), said(syscall(227, "link", "new", 0, 0)), said(syscall(227, "/dev/null", "new", 0, 0)),
	       said(syscall(227, "file", "other", 0, 2)), said(syscall(227, "file", "new", 0, 4)));
	printf("copyfile: from nowhere: %s, to nowhere: %s\n", said(syscall(227, 0, "new", 0, 0)), said(syscall(227, "file", 0, 0, 0)));

	// The labels of the kernel's policies.
	struct mac mac = {sizeof names, names};
	const char *asked[] = {"", "sandbox", "?sandbox", "bogus", "*", "sandbox,amfi", "?sandbox,?amfi", "?sandbox,amfi", "*,?x"};
	for (int i = 0; i < 9; i++) {
		printf("labels \"%s\":", asked[i]);
		strcpy(names, asked[i]), printf(" of the process: %s", said(syscall(386, &mac))), printf(" \"%s\"", names);
		strcpy(names, asked[i]), printf(", by its number: %s", said(syscall(390, getpid(), &mac))), printf(" \"%s\"", names);
		strcpy(names, asked[i]), printf(", of a file: %s", said(syscall(382, "file", &mac))), printf(" \"%s\"", names);
		strcpy(names, asked[i]), printf(", of a link: %s", said(syscall(384, "link", &mac)));
		strcpy(names, asked[i]), printf(", of a descriptor: %s", said(syscall(388, fd, &mac)));
		strcpy(names, asked[i]), printf(", of a volume: %s", said(syscall(425, "/", &mac)));
		strcpy(names, asked[i]), printf("; set on the process: %s", said(syscall(387, &mac)));
		strcpy(names, asked[i]), printf(", on a file: %s", said(syscall(383, "file", &mac)));
		strcpy(names, asked[i]), printf(", on a link: %s", said(syscall(385, "link", &mac)));
		strcpy(names, asked[i]), printf(", on a descriptor: %s\n", said(syscall(389, fd, &mac)));
	}
	strcpy(names, "?sandbox");
	printf("labels of launchd: %s, of no process: %s, of no descriptor: %s, of no file: %s, of no link: %s\n", said(syscall(390, 1, &mac)), said(syscall(390, 99999, &mac)),
	       said(syscall(388, 99, &mac)), said(syscall(382, "nothing", &mac)), said(syscall(384, "nothing", &mac)));
	printf("labels set on no descriptor: %s, on no file: %s\n", said(syscall(389, 99, &mac)), said(syscall(383, "nothing", &mac)));
	printf("labels asked with nothing: %s, set: %s\n", said(syscall(386, 0)), said(syscall(387, 0)));
	strcpy(names, "?sandbox"), mac.length = 0;
	printf("labels in no room: %s, set: %s\n", said(syscall(386, &mac)), said(syscall(387, &mac)));
	mac.length = 8;
	printf("labels in less room than the names take: %s, set: %s\n", said(syscall(386, &mac)), said(syscall(387, &mac)));
	mac.length = 9;
	printf("labels in just the room: %s\n", said(syscall(386, &mac)));
	mac.length = 8192;
	printf("labels in the most room: %s\n", said(syscall(386, &mac)));
	mac.length = 8193;
	printf("labels in more: %s\n", said(syscall(386, &mac)));
	mac.length = 8, mac.names = NULL;
	printf("labels with names nowhere: %s\n", said(syscall(386, &mac)));
	return 0;
}
