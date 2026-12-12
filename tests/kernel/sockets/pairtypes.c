// socketpair checks socket creation before connecting the pair and copying out the descriptors.
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static int pair(int domain, int type, int protocol, int *fd)
{
    if (socketpair(domain, type, protocol, fd) < 0)
        return errno;
    close(fd[0]);
    close(fd[1]);
    return 0;
}

int main(void)
{
    const int domains[] = {-1, 0, 1, 2, 17, 27, 29, 30, 32, 34, 39, 40, 45};
    const int protocols[] = {0, 1, 2, 6, 17, 18, 41, 43, 50, 58, 77, 255, -1};
    int fd[2], next[2];
    for (size_t d = 0; d < sizeof(domains)/sizeof(domains[0]); d++) {
        for (int type = 0; type <= 4; type++) {
            printf("domain %d type %d:", domains[d], type);
            for (size_t i = 0; i < sizeof(protocols)/sizeof(protocols[0]); i++)
                printf(" %d", pair(domains[d], type, protocols[i], fd));
            puts("");
        }
    }
    int *bad = (int *)1;
    printf("bad pointer, invalid protocol %d\n", pair(AF_INET, SOCK_STREAM, 17, bad));
    printf("bad pointer, no connect %d\n", pair(AF_INET, SOCK_STREAM, 6, bad));
    if (pair(AF_LOCAL, SOCK_STREAM, 0, fd))
        return 1;
    printf("bad pointer, stream %d\n", pair(AF_LOCAL, SOCK_STREAM, 0, bad));
    printf("bad pointer, datagram %d\n", pair(AF_LOCAL, SOCK_DGRAM, 0, bad));
    if (pair(AF_LOCAL, SOCK_DGRAM, 0, next))
        return 1;
    printf("descriptors reused %d\n", next[0] == fd[0] && next[1] == fd[1]);
    return 0;
}
