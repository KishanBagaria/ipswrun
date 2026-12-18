// fchmodx_np (fchmod_extended) of a FIFO's descriptor: of the named pipe it is open on, by its
// mode, its access list and its owner, there and once its name is gone; and of what is no file
// (a pipe, a socket, a kqueue), which is refused.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/acl.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int entries(acl_t acl) {
	int n = 0;
	acl_entry_t e;
	for (int id = ACL_FIRST_ENTRY; acl && acl_get_entry(acl, id, &e) == 0; id = ACL_NEXT_ENTRY) n++;
	return n;
}

// listed is how many entries the descriptor's file has in its access list, as fstatx_np says.
static int listed(int fd) {
	filesec_t fs = filesec_init();
	struct stat st;
	acl_t acl = NULL;
	int n = -1;
	if (fstatx_np(fd, &st, fs) == 0) n = filesec_get_property(fs, FILESEC_ACL, &acl) == 0 ? entries(acl) : 0;
	if (acl) acl_free(acl);
	filesec_free(fs);
	return n;
}

static int ofFIFO = 1; // whether the descriptors asked of are the FIFO's

static void said(const char *label, int fd, int result, const char *path) {
	int error = result < 0 ? errno : 0;
	struct stat st = {0}, named = {0};
	int got = fstat(fd, &st);
	printf("%s: %d errno %d", label, result, error);
	if (ofFIFO && got == 0) {
		printf(", mode %o, own %d, list %d", st.st_mode & 07777, st.st_uid == getuid() && st.st_gid == getgid(), listed(fd));
		if (path) printf(", name %o", stat(path, &named) ? 0 : named.st_mode & 07777);
	}
	printf("\n");
}

static filesec_t modeOf(mode_t mode) {
	filesec_t fs = filesec_init();
	filesec_set_property(fs, FILESEC_MODE, &mode);
	return fs;
}

static filesec_t listOf(void) {
	acl_t acl = acl_init(1);
	acl_entry_t e;
	acl_permset_t ps;
	uuid_t someone = {0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0, 0, 0, 1};
	acl_create_entry(&acl, &e);
	acl_set_tag_type(e, ACL_EXTENDED_ALLOW);
	acl_set_qualifier(e, someone);
	acl_get_permset(e, &ps);
	acl_add_perm(ps, ACL_READ_DATA);
	acl_set_permset(e, ps);
	filesec_t fs = filesec_init();
	filesec_set_property(fs, FILESEC_ACL, &acl);
	acl_free(acl);
	return fs;
}

static filesec_t ownerOf(uid_t uid) {
	filesec_t fs = filesec_init();
	filesec_set_property(fs, FILESEC_OWNER, &uid);
	return fs;
}

int main(void) {
	char dir[512];
	snprintf(dir, sizeof dir, "%s/fifomodex.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	umask(0);
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("a", 0600)) return 1;
	int r = open("a", O_RDONLY | O_NONBLOCK), w = open("a", O_WRONLY | O_NONBLOCK);
	if (r < 0 || w < 0) return 2;
	said("mode", r, fchmodx_np(r, modeOf(0640)), "a");
	said("set-ID mode", w, fchmodx_np(w, modeOf(06755)), "a");
	said("list", r, fchmodx_np(r, listOf()), "a");
	said("own user", r, fchmodx_np(r, ownerOf(getuid())), "a");
	said("another user", r, fchmodx_np(r, ownerOf(getuid() + 1)), "a");
	if (unlink("a")) return 3;
	said("unlinked mode", w, fchmodx_np(w, modeOf(0604)), NULL);
	said("unlinked list", r, fchmodx_np(r, listOf()), NULL);
	close(r);
	close(w);
	ofFIFO = 0;
	int p[2], s[2];
	if (pipe(p) || socketpair(AF_UNIX, SOCK_STREAM, 0, s)) return 4;
	said("pipe", p[0], fchmodx_np(p[0], modeOf(0600)), NULL);
	said("socket", s[0], fchmodx_np(s[0], modeOf(0600)), NULL);
	int k = kqueue();
	said("kqueue", k, fchmodx_np(k, modeOf(0600)), NULL);
	chdir("/");
	return rmdir(dir) != 0;
}
