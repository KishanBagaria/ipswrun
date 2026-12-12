// ioctl dispatch and metadata on a Skywalk controller without traffic-rule entitlements.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_var_status.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#define ADD(type) struct { char name[IFNAMSIZ]; struct ifnet_traffic_descriptor_##type desc; struct ifnet_traffic_rule_action_steer action; uint32_t flags; uint8_t id[16]; }
struct query {uint8_t type; uint32_t size,count; uint64_t dest;};

int main(void) {
	uint64_t init[2] = {1,0};
	int fd = syscall(503,init,sizeof init);
	if (fd < 0) return 1;
	unsigned long cmds[] = {_IOWR('n',1,ADD(inet)), _IOW('n',2,uint8_t[16]), _IOWR('n',3,struct query),
	                       _IOWR('n',4,ADD(eth)), _IO('n',5), FIONREAD, FIONBIO, FIOASYNC, FIONCLEX, FIOCLEX};
	for (int i=0;i<sizeof cmds/sizeof *cmds;i++) {
		unsigned char data[256] = {1};
		int rc = ioctl(fd,cmds[i],data);
		printf("%lx: %d/%d\n",cmds[i],rc,rc<0?errno:0);
		if (cmds[i]==FIOASYNC || cmds[i]==FIONBIO) printf("status %x\n", fcntl(fd,F_GETFL) & (O_ASYNC|O_NONBLOCK));
		if (cmds[i]==FIOCLEX || cmds[i]==FIONCLEX) printf("exec %d\n", fcntl(fd,F_GETFD) & FD_CLOEXEC);
	}
	char text[16] = "*";
	struct {size_t len; char *text;} label = {sizeof text,text};
	for (int call=388;call<=389;call++) {
		int rc = syscall(call,fd,&label);
		printf("label %d: %d/%d\n",call,rc,rc<0?errno:0);
	}
	return 0;
}
