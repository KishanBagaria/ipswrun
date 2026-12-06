// The audit system's condition, as root asks it (auditon's A_GETCOND and the older A_OLDGETCOND):
// whether the kernel is auditing, as four bytes or as eight, and no other length.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int auditon(int cmd, void *data, int length);

int main(void) {
	if (getuid() != 0) {
		printf("not root\n");
		return 0;
	}
	int commands[] = {37, 20};
	int lengths[] = {1, 2, 4, 6, 8, 12, 16, 56};
	for (int c = 0; c < 2; c++) {
		for (int l = 0; l < 8; l++) {
			unsigned char data[56];
			memset(data, 0xee, sizeof data);
			errno = 0;
			int r = auditon(commands[c], data, lengths[l]);
			printf("command %d, %d bytes: %d errno %d:", commands[c], lengths[l], r, r ? errno : 0);
			for (int i = 0; i < lengths[l] && i < 16; i++) printf(" %02x", data[i]);
			printf("\n");
		}
	}
	return 0;
}
