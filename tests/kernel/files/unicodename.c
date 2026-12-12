// Kelvin sign decomposes canonically to K. Fullwidth K does not.
#include <TargetConditionals.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>

#define FRAMEWORK "/System/Library/Frameworks/Web"
#define FONT "/System/Library/Fonts/"

static int same(const char *path, const struct stat *first) {
	struct stat st;
	if (stat(path, &st)) return errno == ENOENT ? 0 : -1;
	return first->st_dev == st.st_dev && first->st_ino == st.st_ino;
}

int main(void) {
	struct stat st;
	if (stat(FRAMEWORK "Kit.framework", &st)) return 1;
	printf("canonical %d, case %d, fullwidth %d\n",
	    same(FRAMEWORK "\u212ait.framework", &st),
	    same(FRAMEWORK "\u212aIT.FRAMEWORK", &st),
	    same(FRAMEWORK "\uff2bit.framework", &st));
	struct stat link, alias;
	if (lstat(FRAMEWORK "Kit.framework", &link) || lstat(FRAMEWORK "\u212ait.framework", &alias)) return 3;
	printf("same link %d, distinct target %d\n", link.st_ino == alias.st_ino && link.st_dev == alias.st_dev,
	    link.st_ino != st.st_ino || link.st_dev != st.st_dev);
#if TARGET_OS_OSX
	if (stat(FONT "ヒラキ\u3099ノ角コ\u3099シック W8.ttc", &st)) return 2;
	printf("composed %d, folded %d\n", same(FONT "ヒラギノ角ゴシック W8.ttc", &st),
	    same(FONT "ヒラギノ角ゴシック w8.TTC", &st));
#endif
	return 0;
}
