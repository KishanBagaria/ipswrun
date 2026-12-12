// Compare explicit and inherited ACL entries on APFS clones.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/acl.h>
#include <sys/clonefile.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

static int result(int n) { return n < 0 ? -errno : n; }
static void set(const char *path, int who, int inherit, int inherited) {
	acl_t list = acl_init(2);
	for (int i = 0; i <= inherited; i++) {
		acl_entry_t entry;
		acl_permset_t perms;
		acl_flagset_t flags;
		uuid_t id = {0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0,0,0,who+i};
		acl_create_entry(&list, &entry);
		acl_set_tag_type(entry, ACL_EXTENDED_ALLOW);
		acl_set_qualifier(entry, id);
		acl_get_permset(entry, &perms);
		acl_add_perm(perms, ACL_READ_DATA);
		acl_get_flagset_np(entry, &flags);
		if (inherit) acl_add_flag_np(flags, ACL_ENTRY_FILE_INHERIT | ACL_ENTRY_DIRECTORY_INHERIT);
		if (i) acl_add_flag_np(flags, ACL_ENTRY_INHERITED);
	}
	if (who == 50) {
		acl_flagset_t flags;
		acl_get_flagset_np(list, &flags);
		acl_add_flag_np(flags, ACL_FLAG_NO_INHERIT);
	}
	if (acl_set_file(path, ACL_TYPE_EXTENDED, list)) { perror("acl_set_file"); exit(2); }
	acl_free(list);
}
static void show(const char *path) {
	printf("%s", path);
	acl_t list = acl_get_file(path, ACL_TYPE_EXTENDED);
	if (!list) { printf(" error %d\n", errno); return; }
	acl_flagset_t af;
	acl_get_flagset_np(list, &af);
	if (acl_get_flag_np(af, ACL_FLAG_NO_INHERIT)) printf(" no-inherit");
	acl_entry_t e;
	for (int at = ACL_FIRST_ENTRY; !acl_get_entry(list, at, &e); at = ACL_NEXT_ENTRY) {
		unsigned char *id = acl_get_qualifier(e);
		acl_flagset_t flags;
		acl_get_flagset_np(e, &flags);
		printf(" %d%s%s%s", id[15], acl_get_flag_np(flags, ACL_ENTRY_INHERITED) ? "i" : "",
		       acl_get_flag_np(flags, ACL_ENTRY_FILE_INHERIT) ? "f" : "",
		       acl_get_flag_np(flags, ACL_ENTRY_DIRECTORY_INHERIT) ? "d" : "");
		acl_free(id);
	}
	acl_free(list);
	puts("");
}
static void byfd(const char *what, int fd, int flags) {
	printf("%s %d\n", what, result(fclonefileat(fd, AT_FDCWD, "copy", flags)));
	unlink("copy");
}
int main(void) {
	char temp[512];
	snprintf(temp, sizeof temp, "%s/cloneacl.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(temp) || chdir(temp) || mkdir("src", 0700) || mkdir("dst", 0700)) return 1;
	int fd = open("src/file", O_RDWR|O_CREAT, 0600);
	mkdir("src/sub", 0700);
	set("src/sub", 40, 1, 0);
	set("src", 10, 1, 1);
	set("src/file", 20, 0, 1);
	set("dst", 30, 1, 0);
	show("src");
	show("src/file");
	show("dst");
	for (int i = 0; i < 2; i++) {
		int flags = i ? CLONE_ACL : 0;
		printf("flags %d plain %d\n", flags, result(clonefile("src/file", "plain", flags)));
		show("plain");
		printf("under dst %d\n", result(fclonefileat(fd, AT_FDCWD, "dst/file", flags)));
		show("dst/file");
		printf("tree %d\n", result(clonefile("src", "dst/tree", flags)));
		show("dst/tree");
		show("dst/tree/file");
		show("dst/tree/sub");
		rmdir("dst/tree/sub");
		close(open("dst/tree/new", O_CREAT|O_RDWR, 0600));
		show("dst/tree/new");
		unlink("dst/tree/new");
		unlink("dst/tree/file");
		rmdir("dst/tree");
		unlink("dst/file");
		unlink("plain");
	}
	if (link("src/file", "second")) return 4;
	printf("secluded %d\n", result(renameatx_np(AT_FDCWD, "second", AT_FDCWD, "dst/secluded", RENAME_SECLUDE)));
	show("dst/secluded");
	unlink("dst/secluded");
	set("src/file", 50, 0, 0);
	show("src/file");
	printf("protected %d\n", result(clonefile("src/file", "dst/protected", CLONE_ACL)));
	show("dst/protected");
	unlink("dst/protected");
	struct sockaddr_un un = {sizeof un, AF_UNIX, "special/sock"};
	int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (mkdir("special", 0700) || bind(sock, (void *)&un, sizeof un) || mkfifo("special/fifo", 0600)) return 5;
	printf("socket path %d\n", result(clonefile("special/sock", "sockcopy", 0)));
	printf("special tree %d\n", result(clonefile("special", "treecopy", 0)));
	struct stat st;
	printf("tree socket %d\n", !lstat("treecopy/sock", &st) && S_ISSOCK(st.st_mode));
	struct sockaddr_un copy = {sizeof copy, AF_UNIX, "treecopy/sock"};
	int other = socket(AF_UNIX, SOCK_DGRAM, 0);
	printf("connect clone %d\n", result(connect(other, (void *)&copy, sizeof copy)));
	close(other);
	printf("tree fifo %d\n", !lstat("treecopy/fifo", &st) && S_ISFIFO(st.st_mode));
	unlink("treecopy/sock");
	unlink("treecopy/fifo");
	rmdir("treecopy");
	unlink("special/sock");
	unlink("special/fifo");
	close(sock);
	rmdir("special");
	int pipes[2];
	if (pipe(pipes) || mkfifo("fifo", 0600)) return 3;
	printf("fifo %d\n", result(clonefile("fifo", "copy", 0)));
	byfd("bad flags", -1, 0x8000);
	byfd("write only", open("src/file", O_WRONLY), 0);
	byfd("pipe", pipes[0], 0);
	byfd("socket", socket(AF_UNIX, SOCK_DGRAM, 0), 0);
	byfd("kqueue", kqueue(), 0);
	byfd("null", open("/dev/null", O_RDONLY), 0);
	byfd("fifo fd", open("fifo", O_RDONLY|O_NONBLOCK), 0);
	int dfd = open("src", O_RDONLY|O_DIRECTORY);
	if (rename("src", "moved") || mkdir("src", 0700)) return 6;
	int dr = result(fclonefileat(dfd, AT_FDCWD, "bydir", CLONE_ACL));
	printf("renamed dir %d file %d\n", dr, !stat("bydir/file", &st));
	unlink("bydir/file");
	rmdir("bydir/sub");
	rmdir("bydir");
	rmdir("src");
	if (rename("moved", "src")) return 7;
	close(dfd);
	int old = open("old", O_CREAT|O_RDWR, 0600);
	write(old, "A", 1);
	rename("old", "renamed");
	int newfd = open("old", O_CREAT|O_RDWR, 0600);
	write(newfd, "B", 1);
	close(newfd);
	for (int i = 0; i < 2; i++) {
		if (i) unlink("renamed");
		int r = result(fclonefileat(old, AT_FDCWD, "copy", 0));
		char c = '-';
		int in = open("copy", O_RDONLY);
		if (in >= 0) { read(in, &c, 1); close(in); unlink("copy"); }
		printf("renamed unlinked %d clone %d data %c offset %lld\n", i, r, c, (long long)lseek(old, 0, SEEK_CUR));
	}
	close(old);
	unlink("old");
	symlink("src/file", "link");
	int linkfd = open("link", O_RDONLY|O_SYMLINK);
	int r = result(fclonefileat(linkfd, AT_FDCWD, "copy", 0));
	printf("link %d symlink %d\n", r, !lstat("copy", &st) && S_ISLNK(st.st_mode));
	unlink("copy");
	unlink("link");
	close(linkfd);
	close(fd);
	unlink("fifo");
	unlink("src/file");
	rmdir("src/sub");
	rmdir("src");
	rmdir("dst");
	chdir("/");
	return rmdir(temp) != 0;
}
