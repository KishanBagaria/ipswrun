// The one profile XProtect watches every process by (its "bastion"), which syspolicyd gives
// the kernel and takes away: with the entitlement for it (bastion.entitlements), and without
// (nobastion.c, which is this), where all of it is refused. With the entitlement it prints
// what a probe signed with it printed in a virtual machine (macOS 27.2) once that machine's
// own profile had been taken away; a Mac with SIP on does not run a program so signed.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct sandbox_profile { char *builtin; unsigned char *data; size_t size; };
struct sandbox_profile *sandbox_compile_string(const char *, void *, char **);
int sandbox_unregister_bastion_profile(void);
int sandbox_register_bastion_profile(void *, unsigned long);

static void say(const char *what, int r) {
	printf("%s: %s\n", what, r ? strerror(errno) : "done");
	errno = 0;
}

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	char *err = 0;
	struct sandbox_profile *p = sandbox_compile_string("(version 1)(allow default)", 0, &err);
	printf("a profile compiled: %d, of some bytes: %d\n", p != 0, p && p->size > 0);
	if (!p)
		return 1;
	say("with none registered, taken away", sandbox_unregister_bastion_profile());
	say("nothing registered as one", sandbox_register_bastion_profile(0, 0));
	say("bytes from nowhere", sandbox_register_bastion_profile((void *)8, 64));
	say("a profile registered", sandbox_register_bastion_profile(p->data, p->size));
	say("another over it", sandbox_register_bastion_profile(p->data, p->size));
	say("taken away", sandbox_unregister_bastion_profile());
	say("and again", sandbox_unregister_bastion_profile());
	return 0;
}
