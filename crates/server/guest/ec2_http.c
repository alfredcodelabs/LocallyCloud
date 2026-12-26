/* Minimal HTTP guest for ami-locallycloud-http. No guest libc or loader is needed. */
#include <asm/unistd.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

long guest_syscall(long number, long a, long b, long c, long d, long e, long f);

enum {
    MAX_TCP_PORT = 65535,
    BACKLOG = 16,
    CLIENT_TIMEOUT_SECONDS = 1,
    REQUEST_BYTES = 4096,
};

static long syscall3(long number, long first, long second, long third) {
    return guest_syscall(number, first, second, third, 0, 0, 0);
}

static unsigned short parse_port(const char *input) {
    unsigned port = 0;
    for (; *input; ++input) {
        if (*input < '0' || *input > '9') {
            return 0;
        }
        port = port * 10 + (unsigned)(*input - '0');
        if (port > MAX_TCP_PORT) {
            return 0;
        }
    }
    return (unsigned short)port;
}

static void respond(long client) {
    const struct timeval timeout = { .tv_sec = CLIENT_TIMEOUT_SECONDS, .tv_usec = 0 };
    if (guest_syscall(__NR_setsockopt, client, SOL_SOCKET, SO_RCVTIMEO, (long)&timeout, sizeof(timeout), 0) < 0 ||
        guest_syscall(__NR_setsockopt, client, SOL_SOCKET, SO_SNDTIMEO, (long)&timeout, sizeof(timeout), 0) < 0) {
        return;
    }
    char request[REQUEST_BYTES];
    if (syscall3(__NR_read, client, (long)request, sizeof(request)) <= 0) {
        return;
    }
    static const char response[] =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    unsigned sent = 0;
    while (sent < sizeof(response) - 1) {
        long written = guest_syscall(__NR_sendto, client, (long)(response + sent),
                                     sizeof(response) - 1 - sent, MSG_NOSIGNAL, 0, 0);
        if (written <= 0) {
            return;
        }
        sent += (unsigned)written;
    }
}

static int serve(unsigned short port) {
    const struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = __builtin_bswap16(port),
        .sin_addr = { .s_addr = INADDR_ANY },
    };
    long listener = syscall3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (listener < 0 ||
        syscall3(__NR_bind, listener, (long)&address, sizeof(address)) < 0 ||
        syscall3(__NR_listen, listener, BACKLOG, 0) < 0) {
        return 1;
    }
    for (;;) {
        long client = syscall3(__NR_accept, listener, 0, 0);
        if (client == -EINTR || client == -ECONNABORTED) {
            continue;
        }
        if (client < 0) {
            return 1;
        }
        respond(client);
        syscall3(__NR_close, client, 0, 0);
    }
}

__attribute__((noreturn)) void guest_main(long argc, char **argv) {
    unsigned short port = argc == 2 ? parse_port(argv[1]) : 0;
    syscall3(__NR_exit_group, port ? serve(port) : 2, 0, 0);
    __builtin_unreachable();
}
