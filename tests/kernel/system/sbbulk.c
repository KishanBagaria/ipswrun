// sbbulk: sandbox_check_bulk, as Spotlight's index asks it of the files it would answer a client
// with: an operation of a process (here itself, in no sandbox) for each of many files, each
// named by its number and its volume's id, with a result for each.
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

// Looked up, as a release before it has none.
static int (*sandbox_check_bulk)(audit_token_t *token, const char *operation, int flags, int count, void *items, void *results);

static struct {
	uint64_t number, volume;
} items[8];
static unsigned char results[8];
static int n;

static void add(const char *path) {
	struct stat st;
	struct statfs fs;
	if (lstat(path, &st) || statfs(path, &fs)) {
		printf("cannot stat %s: %d\n", path, errno);
		exit(1);
	}
	items[n].number = st.st_ino;
	memcpy(&items[n++].volume, &fs.f_fsid, 8);
}

static void check(const char *label, audit_token_t *token, const char *operation, int flags, int count, void *list, void *out) {
	memset(results, 7, sizeof results);
	errno = 0;
	int rc = sandbox_check_bulk(token, operation, flags, count, list, out);
	printf("%s: %d %d:", label, rc, errno);
	for (int i = 0; i < n; i++) printf(" %d", results[i]);
	puts("");
}

int main(void) {
	audit_token_t self;
	mach_msg_type_number_t size = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &size)) return 1;
	sandbox_check_bulk = dlsym(RTLD_DEFAULT, "sandbox_check_bulk");
	const int *report = dlsym(RTLD_DEFAULT, "SANDBOX_CHECK_NO_REPORT");
	if (!sandbox_check_bulk || !report) {
		puts("no sandbox_check_bulk");
		return 0;
	}
	char mine[1024];
	snprintf(mine, sizeof mine, "%s/sbbulk-%d", getenv("HOME"), getpid());
	close(open(mine, O_CREAT | O_WRONLY, 0600));
	add(mine);
	add(getenv("HOME"));
	add("/bin/ls");
	add("/");
	add("/System/Volumes/Preboot");
	items[n].number = 0x7fffffffffff, items[n++].volume = items[0].volume; // no such file
	items[n].number = items[0].number, items[n++].volume = 0x1234;     // no such volume
	int none = *report;
	check("read", &self, "file-read-data", none, n, items, results);
	check("read, reported", &self, "file-read-data", 0, n, items, results);
	check("no operation", &self, NULL, none, n, items, results);
	check("no such operation", &self, "no-such-operation", none, n, items, results);
	check("none", &self, "file-read-data", none, 0, items, results);
	check("no items", &self, "file-read-data", none, n, NULL, results);
	check("no results", &self, "file-read-data", none, n, items, NULL);
	audit_token_t other = self;
	other.val[5] = 99999;
	check("no such process", &other, "file-read-data", none, n, items, results);
	other = self;
	other.val[7]++;
	check("another version", &other, "file-read-data", none, n, items, results);
	check("flag 0x8000000", &self, "file-read-data", 0x8000000, n, items, results);
	check("flags 0x48000000", &self, "file-read-data", 0x48000000, n, items, results);
	check("flag 1", &self, "file-read-data", 1, n, items, results);
	check("flag 0x10000000", &self, "file-read-data", 0x10000000, n, items, results);
	unlink(mine);
	return 0;
}
