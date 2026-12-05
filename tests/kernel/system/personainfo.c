// What a persona is, asked by its number (persona request 5): of a user here, and of root in
// personainforoot.c. The one a Mac has while a user is logged in (1000) is left out: see limits.md.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
extern int kpersona_info(uid_t id, void *info);
extern int __persona(unsigned op, unsigned flags, void *info, uid_t *id, size_t *idlen, char *path);
int main(void) {
	unsigned ids[] = {0, 0xFFFFFFFF, 1, 2, 499, 501, 0x7FFFFFFF, 0xFFFFFFFE};
		for (int i = 0; i < 8; i++) for (unsigned v = 0; v < 4; v++) {
		unsigned info[100]; memset(info, 0, sizeof info); info[0] = v;
		uid_t id = ids[i]; size_t n = 1;
		int r = __persona(5, 0, info, &id, &n, 0); int e = r ? errno : 0;
		if (v == 2 || e != (ids[i] == 0 || ids[i] == 0xFFFFFFFF ? 3 : 3)) printf("id %#x version %u: %d errno %d, id then %#x, count %zu\n", ids[i], v, r, e, id, n);
	}
	uid_t id = 501; size_t n = 1;
	int r = __persona(5, 0, 0, &id, &n, 0); printf("no info: %d errno %d\n", r, r ? errno : 0);
	unsigned info[100] = {2}; n = 0; r = __persona(5, 0, info, &id, &n, 0); printf("count 0: %d errno %d\n", r, r ? errno : 0);
	r = __persona(5, 0, info, &id, 0, 0); printf("no count: %d errno %d\n", r, r ? errno : 0);
	r = __persona(5, 0, info, 0, 0, 0); printf("no id: %d errno %d\n", r, r ? errno : 0);
	r = __persona(5, 7, info, &id, &n, 0); printf("flags 7: %d errno %d\n", r, r ? errno : 0);
	return 0;
}
