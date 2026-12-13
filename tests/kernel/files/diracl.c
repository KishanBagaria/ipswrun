// XNU access1 asks for both adding a file and adding a subdirectory
// when testing directory W_OK. Deleting a child is independent.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/acl.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

static int result(int r) { return r < 0 ? -errno : r; }

// access_extended (284) expresses individual rights in bits 8 and above.
static int extended(const char *name, unsigned rights) {
	struct { unsigned offset, flags, pad[2]; char path[1024]; } entry = {16, rights << 8};
	strlcpy(entry.path, name, sizeof entry.path);
	int error = -1;
	register long x0 asm("x0") = (long)&entry, x1 asm("x1") = 16 + strlen(name) + 1;
	register long x2 asm("x2") = (long)&error, x3 asm("x3") = -1, x16 asm("x16") = 284;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry), "+r"(x1)
	             : "r"(x2), "r"(x3), "r"(x16) : "cc", "memory");
	return carry ? -x0 : error;
}

static unsigned user_access(const char *path, int volume) {
	struct attrlist a = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_USERACCESS,
	    .volattr = volume ? ATTR_VOL_INFO | ATTR_VOL_MOUNTPOINT : 0};
	unsigned buf[1024];
	if (getattrlist(path, &a, buf, sizeof buf, 0)) exit(3);
	return buf[1];
}

static void check(const char *name, int mode, int rights) {
	acl_t list = acl_init(1);
	acl_entry_t e;
	uuid_t everyone = {0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0,0,0,12};
	if (!list || acl_create_entry(&list, &e) ||
	    acl_set_tag_type(e, mode & 0200 ? ACL_EXTENDED_DENY : ACL_EXTENDED_ALLOW) ||
	    acl_set_qualifier(e, everyone) || acl_set_permset_mask_np(e, rights) ||
	    chmod(name, mode) || acl_set_file(name, ACL_TYPE_EXTENDED, list)) exit(2);
	acl_free(list);
	printf("user access %u volume %u\n", user_access(name, 0), user_access(name, 1));
	char child[1030];
	snprintf(child, sizeof child, "%s/file", name);
	printf("individual %d %d %d delete file %d\n", extended(name, ACL_ADD_FILE),
	       extended(name, ACL_ADD_SUBDIRECTORY), extended(name, ACL_DELETE_CHILD), extended(child, ACL_DELETE));
	printf("mode %o rights %x write %d read-write %d all %d\n", mode, rights,
	       result(access(name, W_OK)), result(access(name, R_OK | W_OK)),
	       result(faccessat(AT_FDCWD, name, R_OK | W_OK | X_OK, AT_EACCESS)));
}

int main(void) {
	char tmp[1024];
	snprintf(tmp, sizeof tmp, "%s/diracl.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(tmp)) return 1;
	char child[1030];
	snprintf(child, sizeof child, "%s/file", tmp);
	int fd = open(child, O_CREAT | O_RDWR, 0600);
	if (fd < 0) return 2;
	close(fd);
	int rights[] = {ACL_ADD_FILE, ACL_ADD_SUBDIRECTORY, ACL_DELETE_CHILD, ACL_ADD_FILE | ACL_ADD_SUBDIRECTORY,
	               ACL_ADD_FILE | ACL_DELETE_CHILD, ACL_ADD_SUBDIRECTORY | ACL_DELETE_CHILD,
	               ACL_ADD_FILE | ACL_ADD_SUBDIRECTORY | ACL_DELETE_CHILD, ACL_LIST_DIRECTORY, ACL_SEARCH};
	for (int i = 0; i < sizeof rights / sizeof rights[0]; i++) {
		check(tmp, 0700, rights[i]);
		check(tmp, 0500, rights[i]);
	}
	return chmod(tmp, 0700) || unlink(child) || rmdir(tmp);
}
