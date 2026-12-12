// Ask libinfo for supplementary groups. Compare named memberships because
// a Mac can have additional groups created by local services.
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
	const char *user = "_www";
	struct passwd *pw = getpwnam(user);
	if (!pw) return 1;
	int groups[256], count = sizeof groups / sizeof *groups;
	if (getgrouplist(user, pw->pw_gid, groups, &count) < 0) return 2;

	const char *names[] = {"everyone", "localaccounts", "_lpoperator"};
	for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
		struct group *group = getgrnam(names[i]);
		if (!group) return 3;
		int member = 0;
		for (int j = 0; j < count; j++) {
			if ((gid_t)groups[j] == group->gr_gid) member = 1;
		}
		printf("%s in %s: %s\n", user, names[i], member ? "yes" : "no");
	}
	return 0;
}
