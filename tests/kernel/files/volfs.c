// A file looked for by the id of its volume and its number there, as a path: /.vol/<id>/<number>,
// with more of a path after it or not, which mds uses for its own folders. Of a directory made
// here, of a file in it, of a volume's root and of the system's files.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void same(const char *what, const char *path, const struct stat *want) {
	struct stat st;
	errno = 0;
	int r = stat(path, &st);
	if (r != 0) {
		printf("%s: -1 errno %d\n", what, errno);
		return;
	}
	printf("%s: %s\n", what, st.st_dev == want->st_dev && st.st_ino == want->st_ino ? "the same file" : "another file");
}

static void fails(const char *what, const char *path) {
	struct stat st;
	errno = 0;
	int r = stat(path, &st);
	printf("%s: %d errno %d\n", what, r, errno);
}

int main(void) {
	char dir[256], file[256], path[1200], cwd[1024];
	snprintf(dir, sizeof dir, "%s/volfs.%d", getenv("HOME") ? getenv("HOME") : "/tmp", getpid());
	mkdir(dir, 0755);
	snprintf(file, sizeof file, "%s/a", dir);
	int fd = open(file, O_CREAT | O_WRONLY, 0644);
	write(fd, "hello\n", 6);
	close(fd);

	struct stat d, f, root, dyld, data;
	struct statfs sd, ssys;
	stat(dir, &d); stat(file, &f); statfs(dir, &sd);
	stat("/usr/lib/dyld", &dyld); statfs("/usr/lib/dyld", &ssys);
	stat("/System/Volumes/Data", &data); stat("/", &root);
	int id = sd.f_fsid.val[0], sys = ssys.f_fsid.val[0];

	snprintf(path, sizeof path, "/.vol/%d/%llu", id, (unsigned long long)d.st_ino);
	same("a directory", path, &d);
	snprintf(path, sizeof path, "/.vol/%d/%llu/a", id, (unsigned long long)d.st_ino);
	same("a file in it", path, &f);
	snprintf(path, sizeof path, "/.vol/%d//%llu", id, (unsigned long long)f.st_ino);
	same("a file, two slashes", path, &f);
	snprintf(path, sizeof path, "/.vol/%d/%llu", id, (unsigned long long)f.st_ino);
	errno = 0;
	fd = open(path, O_RDONLY);
	char buf[16] = {0};
	printf("opened: %s\n", fd >= 0 && read(fd, buf, sizeof buf - 1) > 0 ? buf : strerror(errno));
	if (fd >= 0) {
		char got[1024] = {0};
		fcntl(fd, F_GETPATH, got);
		printf("its path is the file's: %s\n", strcmp(got, file) == 0 ? "yes" : got);
		close(fd);
	}
	snprintf(path, sizeof path, "/.vol/%d/%llu/..", id, (unsigned long long)d.st_ino);
	struct stat up;
	stat(dir, &up);
	char parent[256];
	snprintf(parent, sizeof parent, "%s/..", dir);
	stat(parent, &up);
	same("up from the directory", path, &up);
	if (chdir(path) == 0 && getcwd(cwd, sizeof cwd)) {
		snprintf(parent, sizeof parent, "%s", dir);
		*strrchr(parent, '/') = 0;
		printf("chdir there: %s\n", strcmp(cwd, parent) == 0 ? "the parent" : cwd);
		chdir("/");
	}
	snprintf(path, sizeof path, "/.vol/%d/2", id);
	same("number 2 of the data volume, the group's root", path, &root);
	snprintf(path, sizeof path, "/.vol/%d/@", id);
	same("@ of the data volume", path, &root);
	same("not the data volume's own root", path, &data);
	snprintf(path, sizeof path, "/.vol/%d/2/Users", id);
	struct stat users;
	stat("/Users", &users);
	same("Users under it", path, &users);
	snprintf(path, sizeof path, "/.vol/%d/2", sys);
	same("number 2 of the system volume", path, &root);
	snprintf(path, sizeof path, "/.vol/%d/%llu", sys, (unsigned long long)dyld.st_ino);
	same("dyld by the system volume", path, &dyld);

	snprintf(path, sizeof path, "/.vol/%d/%llu", id, 0x7fffffff12345ULL);
	fails("a number there is no file of", path);
	snprintf(path, sizeof path, "/.vol/%d/0", id);
	fails("number 0", path);
	snprintf(path, sizeof path, "/.vol/%d/", id);
	fails("no number", path);
	snprintf(path, sizeof path, "/.vol/%d", id);
	fails("no slash after the volume", path);
	snprintf(path, sizeof path, "/.vol/0/%llu", (unsigned long long)d.st_ino);
	fails("volume 0", path);
	snprintf(path, sizeof path, "/.vol/%d/%llu", 0x7777, (unsigned long long)d.st_ino);
	fails("a volume there is none of", path);
	snprintf(path, sizeof path, "/.vol/x/%llu", (unsigned long long)d.st_ino);
	fails("a volume not a number", path);
	snprintf(path, sizeof path, "/.vol/%d/%llu/nothing", id, (unsigned long long)d.st_ino);
	fails("a name not there under it", path);
	snprintf(path, sizeof path, "/.vol/%d/%llu/a", id, (unsigned long long)f.st_ino);
	fails("a name under a file", path);
	snprintf(path, sizeof path, "/.vol/%d/2Users", id);
	fails("2 and a name after it with no slash", path);
	char beside[300];
	snprintf(beside, sizeof beside, "%sfoo", dir);
	mkdir(beside, 0755);
	snprintf(path, sizeof path, "/.vol/%d/%llufoo", id, (unsigned long long)d.st_ino);
	fails("the directory's number and a name with no slash, a directory of that name beside it", path);
	rmdir(beside);
	snprintf(path, sizeof path, "/.vol/%d/@x", id);
	fails("@ and a name with no slash", path);
	snprintf(path, sizeof path, "/.vol/%d/@/Users", id);
	same("Users under @", path, &users);
	char locked[300], inner[320];
	snprintf(locked, sizeof locked, "%s/locked", dir);
	snprintf(inner, sizeof inner, "%s/f", locked);
	mkdir(locked, 0755);
	close(open(inner, O_CREAT | O_WRONLY, 0644));
	struct stat in;
	stat(inner, &in);
	chmod(locked, 0);
	snprintf(path, sizeof path, "/.vol/%d/%llu", id, (unsigned long long)in.st_ino);
	fails("a file under a directory that may not be searched", path);
	chmod(locked, 0755);
	unlink(inner);
	rmdir(locked);
	struct stat v;
	errno = 0;
	printf("/.vol: %d errno %d, a directory %d\n", stat("/.vol", &v), errno, S_ISDIR(v.st_mode));

	unlink(file);
	snprintf(path, sizeof path, "/.vol/%d/%llu", id, (unsigned long long)f.st_ino);
	fails("a file removed", path);
	rmdir(dir);
	return 0;
}
