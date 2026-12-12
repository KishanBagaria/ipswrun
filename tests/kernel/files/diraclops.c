// XNU distinguishes adding files, adding directories, deleting children
// and deleting a particular object. Measure each with everyone ACLs.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/acl.h>
#include <sys/clonefile.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

static void aclgroup(const char *name, int allow, unsigned rights, unsigned group) {
	acl_t list = acl_init(1);
	acl_entry_t e;
	uuid_t everyone = {0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0,0,0,12};
	group = htonl(group);
	__builtin_memcpy(everyone + 12, &group, sizeof group);
	if (!list || (rights && (acl_create_entry(&list, &e) ||
	    acl_set_tag_type(e, allow ? ACL_EXTENDED_ALLOW : ACL_EXTENDED_DENY) ||
	    acl_set_qualifier(e, everyone) || acl_set_permset_mask_np(e, rights))) ||
	    acl_set_file(name, ACL_TYPE_EXTENDED, list)) exit(2);
	acl_free(list);
}

static void acl(const char *name, int allow, unsigned rights) {
	aclgroup(name, allow, rights, 12);
}

static int result(int r) { return r < 0 ? -errno : r; }
static int create(const char *path) {
	int fd = open(path, O_CREAT | O_WRONLY | O_EXCL, 0600);
	return fd < 0 ? -errno : close(fd);
}

static void check(int allow, unsigned rights) {
	if (mkdir("d",0700) || create("d/f") || create("d/r") || create("d/o") || create("d/out") ||
	    mkdir("d/a",0700) || mkdir("d/b",0700) || mkdir("d/c",0700) || mkdir("d/u",0700) ||
	    create("in") || create("over") || mkdir("indir",0700) || mkdir("overdir",0700)) exit(3);
	if (chmod("d", allow ? 0500 : 0700)) exit(4);
	acl("d", allow, rights);
	printf("%s %x file %d dir %d link %d sym %d fifo %d exists %d\n", allow ? "allow" : "deny", rights,
	       create("d/new"), result(mkdir("d/newdir",0700)), result(link("src","d/l")),
	       result(symlink("src","d/s")), result(mkfifo("d/p",0600)), create("d/f"));
	struct sockaddr_un addr = {.sun_family=AF_UNIX,.sun_len=sizeof addr,.sun_path="d/socket"};
	int sock = socket(AF_UNIX,SOCK_STREAM,0);
	if (sock < 0) exit(11);
	printf("socket %d clone %d directory %d\n", result(bind(sock,(struct sockaddr *)&addr,sizeof addr)),
	       result(clonefile("src","d/copy",0)),result(clonefile("srcdir","d/copied",0)));
	close(sock);
	printf("remove %d %d rename %d %d in %d %d over %d %d out %d %d\n",
	       result(unlink("d/f")), result(rmdir("d/a")), result(rename("d/r","d/r2")), result(rename("d/b","d/b2")),
	       result(rename("in","d/in")), result(rename("indir","d/indir")), result(rename("over","d/o")),
	       result(rename("overdir","d/c")), result(rename("d/out","out")), result(rename("d/u","outdir")));
	acl("d", 0, 0);
	if (chmod("d",0700)) exit(5);
	const char *files[] = {"d/socket","d/copy","d/new","d/l","d/s","d/p","d/f","d/r","d/r2","d/in","d/o","d/out","in","over","out",NULL};
	const char *dirs[] = {"d/copied","d/newdir","d/a","d/b","d/b2","d/indir","d/c","d/u","indir","overdir","outdir","d",NULL};
	for (int i=0;files[i];i++) unlink(files[i]);
	for (int i=0;dirs[i];i++) rmdir(dirs[i]);
}

static void precedence(int allow) {
	if (mkdir("d",0700) || create("d/file") || create("d/name") || create("d/old") ||
	    mkdir("d/sub",0700) || create("replace")) exit(6);
	acl("d", !allow, ACL_DELETE_CHILD);
	acl("d/file", allow, ACL_DELETE);
	acl("d/name", allow, ACL_DELETE);
	acl("d/old", allow, ACL_DELETE);
	acl("d/sub", allow, ACL_DELETE);
	printf("child %s unlink %d rmdir %d rename %d replace %d\n",allow ? "allow":"deny",
	       result(unlink("d/file")),result(rmdir("d/sub")),result(rename("d/name","d/new")),result(rename("replace","d/old")));
	acl("d",0,0);
	if (!allow) {
		acl("d/file",0,0); acl("d/sub",0,0); acl("d/name",0,0); acl("d/old",0,0);
	}
	unlink("d/file"); rmdir("d/sub"); unlink("d/name"); unlink("d/new"); unlink("replace"); unlink("d/old");
	if (rmdir("d")) exit(7);
}

static void dirrename(void) {
	if (mkdir("d",0700) || mkdir("d/from",0700) || mkdir("to",0700)) exit(8);
	acl("d/from", 0, ACL_ADD_SUBDIRECTORY);
	printf("rename directory denied source %d\n", result(rename("d/from","d/other")));
	if (!access("d/other",F_OK)) rename("d/other","d/from");
	printf("move directory denied source %d\n", result(rename("d/from","other")));
	if (!access("other",F_OK)) rename("other","d/from");
	acl("d/from", 0, 0);
	acl("to", 0, ACL_ADD_SUBDIRECTORY);
	printf("rename directory denied destination %d\n", result(rename("d/from","to")));
	acl("to", 0, 0);
	if (access("d/from",F_OK) && mkdir("d/from",0700)) exit(10);
	acl("d", 0, ACL_DELETE_CHILD | ACL_ADD_SUBDIRECTORY);
	printf("rename self %d\n", result(rename("d/from","d/from")));
	acl("d", 0, 0);
	if (rmdir("d/from") || rmdir("to") || rmdir("d")) exit(9);
}

static void groups(void) {
	if (mkdir("d",0700)) exit(12);
	unsigned ids[] = {getgid(), 5, 73000211};
	for (int i=0;i<3;i++) {
		aclgroup("d", 0, ACL_ADD_FILE, ids[i]);
		printf("group %d create %d\n", i, create("d/file"));
		unlink("d/file");
	}
	acl("d",0,0);
	if (rmdir("d")) exit(13);
}

static void searchandmove(void) {
	if (mkdir("search",0700) || chmod("search",0100)) exit(14);
	acl("search",1,ACL_ADD_FILE | ACL_DELETE_CHILD);
	printf("search only create %d",create("search/file"));
	printf(" remove %d\n",result(unlink("search/file")));
	acl("search",0,0);
	if (chmod("search",0700) || rmdir("search") || mkdir("dst",0700) || mkdir("move",0500)) exit(15);
	acl("move",1,ACL_ADD_SUBDIRECTORY);
	printf("move allowed %d\n",result(rename("move","dst/moved")));
	if (access("dst/moved",F_OK) == 0) {
		acl("dst/moved",0,0);
		if (rmdir("dst/moved")) exit(16);
	} else if (rmdir("move")) exit(17);
	acl("dst",0,ACL_ADD_SUBDIRECTORY);
	printf("file over directory %d\n",result(rename("src","dst")));
	acl("dst",0,0);
	if (rmdir("dst")) exit(18);
}

static void clonefd(void) {
	if (mkdir("d",0700) || mkdir("old",0700)) exit(19);
	if (chmod("d",0500)) exit(23);
	acl("d",0,ACL_ADD_SUBDIRECTORY);
	printf("clone system directory %d\n",result(clonefile("/usr/lib","d/system",0)));
	acl("d",0,0);
	if (chmod("d",0700)) exit(24);
	int fd = open("old",O_RDONLY|O_DIRECTORY);
	if (fd < 0 || rename("old","moved") || create("old")) exit(20);
	acl("d",0,ACL_ADD_SUBDIRECTORY);
	printf("clone replaced denied %d\n",result(fclonefileat(fd,AT_FDCWD,"d/replaced",0)));
	acl("d",0,ACL_ADD_FILE);
	printf("clone replaced allowed %d\n",result(fclonefileat(fd,AT_FDCWD,"d/allowed",0)));
	if (rmdir("moved")) exit(21);
	acl("d",0,ACL_ADD_SUBDIRECTORY);
	printf("clone unlinked denied %d\n",result(fclonefileat(fd,AT_FDCWD,"d/unlinked",0)));
	acl("d",0,0);
	close(fd);
	rmdir("d/replaced"); rmdir("d/allowed"); rmdir("d/unlinked");
	if (unlink("old") || rmdir("d")) exit(22);
}

int main(void) {
	char tmp[1024];
	snprintf(tmp, sizeof tmp, "%s/diraclops.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(tmp) || chdir(tmp) || create("src") || mkdir("srcdir",0700)) return 1;
	unsigned rights[] = {ACL_ADD_FILE,ACL_ADD_SUBDIRECTORY,ACL_DELETE_CHILD,ACL_ADD_FILE|ACL_DELETE_CHILD,
	                     ACL_ADD_SUBDIRECTORY|ACL_DELETE_CHILD,ACL_ADD_FILE|ACL_ADD_SUBDIRECTORY|ACL_DELETE_CHILD};
	for (int i=0;i<sizeof rights/sizeof rights[0];i++) {
		check(0,rights[i]);
		check(1,rights[i]);
	}
	searchandmove();
	clonefd();
	groups();
	dirrename();
	precedence(0);
	precedence(1);
	return rmdir("srcdir") || unlink("src") || chdir("/") || rmdir(tmp);
}
