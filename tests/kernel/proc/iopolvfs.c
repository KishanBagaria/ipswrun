// XNU validates policy, scope and entitlement in different orders.
#include <errno.h>
#include <stdio.h>
#include <sys/resource.h>

static int result(int r) { return r < 0 ? -errno : r; }

int main(void) {
	for (int type = 1; type <= 17; type++) {
		printf("%d", type);
		for (int scope = 0; scope <= 2; scope++) {
			printf(" | %d", result(getiopolicy_np(type, scope)));
			for (int policy = 3; policy >= 0; policy--) {
				// Turning access-time updates off needs a separate file probe.
				if (type == 2 && policy == 1 && scope < 2) continue;
				int r = result(setiopolicy_np(type, scope, policy));
				printf(" %d/%d", r, result(getiopolicy_np(type, scope)));
			}
		}
		putchar('\n');
	}
	return 0;
}
