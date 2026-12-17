// A sandbox check of removing a file (file-write-unlink), of a process that is not confined: denied
// of what is restricted or not to be removed (SF_RESTRICTED, SF_NOUNLINK) and of what is not
// there, allowed of the rest; a path followed to what it names or not (SANDBOX_CHECK_NOFOLLOW),
// and denied unless written as the file's own name if asked so (SANDBOX_CHECK_CANONICAL).
// diskarbitrationd asks this of /Volumes/<the root volume's name>, its link to /, before renaming.
#include <limits.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

enum sandbox_filter_type { SANDBOX_FILTER_NONE, SANDBOX_FILTER_PATH };
extern const enum sandbox_filter_type SANDBOX_CHECK_CANONICAL, SANDBOX_CHECK_NOFOLLOW;
int sandbox_check_by_audit_token(audit_token_t, const char *, int, ...);

int main(void) {
	audit_token_t token;
	mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count)) return 1;
	char dir[PATH_MAX], link[PATH_MAX], real[PATH_MAX];
	const char *tmp = getenv("TMPDIR");
	snprintf(dir, sizeof dir, "%s/sbunlink.XXXXXX", tmp ? tmp : "/tmp");
	if (!mkdtemp(dir) || !realpath(dir, real)) return 1;
	snprintf(link, sizeof link, "%s/root", real);
	if (symlink("/", link)) return 1;
	const char *paths[] = {link, "/", "/Volumes", "/nonexistent", "/tmp", "/private/tmp", "/Library",
	                       "/System", "/private/var/db", "/Volumes/../Volumes", "/Volumes/"};
	int types[] = {SANDBOX_FILTER_PATH, SANDBOX_FILTER_PATH | SANDBOX_CHECK_CANONICAL, SANDBOX_FILTER_PATH | SANDBOX_CHECK_NOFOLLOW,
	               SANDBOX_FILTER_PATH | SANDBOX_CHECK_CANONICAL | SANDBOX_CHECK_NOFOLLOW};
	for (int i = 0; i < 11; i++) {
		printf("%s:", i == 0 ? "a link to /" : paths[i]);
		for (int t = 0; t < 4; t++) printf(" %d", sandbox_check_by_audit_token(token, "file-write-unlink", types[t], paths[i]));
		printf("\n");
	}
	unlink(link);
	rmdir(real);
	return 0;
}
