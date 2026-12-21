/* Independent OpenSSL DTLS server. Input is u32 BE record length + record bytes;
 * output is decrypted application bytes. The explicit pipe framing preserves
 * each SOME/IP datagram instead of letting a CLI coalesce stdin reads. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

static FILE *keys;
static void keylog(const SSL *ssl, const char *line) {
    (void)ssl;
    fprintf(keys, "%s\n", line);
    fflush(keys);
}
static double now(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) abort();
    return (double)value.tv_sec + (double)value.tv_nsec / 1000000000.0;
}
static int exact(int fd, unsigned char *bytes, size_t size, int write_mode) {
    while (size) {
        ssize_t count = write_mode ? write(fd, bytes, size) : read(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return 0;
        bytes += (size_t)count;
        size -= (size_t)count;
    }
    return 1;
}
static int retry(SSL *ssl, int result, int fd, double deadline) {
    int error = SSL_get_error(ssl, result);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) return 0;
    struct pollfd peer = {fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0};
    int ready = poll(&peer, 1, 100);
    if (ready < 0 && errno != EINTR) return 0;
    if (DTLSv1_handle_timeout(ssl) < 0) return 0;
    return now() < deadline;
}
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    char *tail;
    long port = strtol(argv[1], &tail, 10);
    if (*tail || port < 1 || port > 65535) return 2;
    keys = fopen(argv[4], "w");
    if (!keys) return 2;
    SSL_CTX *context = SSL_CTX_new(DTLS_server_method());
    if (!context || !SSL_CTX_set_min_proto_version(context, DTLS1_2_VERSION)
        || !SSL_CTX_use_certificate_chain_file(context, argv[2])
        || !SSL_CTX_use_PrivateKey_file(context, argv[3], SSL_FILETYPE_PEM)
        || !SSL_CTX_check_private_key(context)) goto error;
    SSL_CTX_set_keylog_callback(context, keylog);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) goto error;
    struct sockaddr_in local = {0}, remote = {0};
    local.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &local.sin_addr) != 1) goto socket_error;
    local.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&local, sizeof(local))) goto socket_error;
    fprintf(stderr, "READY\n"); fflush(stderr);
    struct pollfd initial = {fd, POLLIN, 0};
    if (poll(&initial, 1, 10000) <= 0) goto socket_error;
    unsigned char first;
    socklen_t remote_size = sizeof(remote);
    if (recvfrom(fd, &first, 1, MSG_PEEK, (struct sockaddr *)&remote, &remote_size) < 0
        || connect(fd, (struct sockaddr *)&remote, remote_size)
        || fcntl(fd, F_SETFL, O_NONBLOCK)) goto socket_error;
    SSL *ssl = SSL_new(context);
    if (!ssl) goto socket_error;
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    if (!bio) { SSL_free(ssl); goto socket_error; }
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &remote);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
    if (SSL_set_mtu(ssl, 1416) <= 0) { SSL_free(ssl); goto socket_error; }
    double deadline = now() + 5;
    int result;
    while ((result = SSL_accept(ssl)) != 1) {
        if (!retry(ssl, result, fd, deadline)) { SSL_free(ssl); goto socket_error; }
    }
    fprintf(stderr, "ESTABLISHED %s:%u\n", inet_ntoa(remote.sin_addr), ntohs(remote.sin_port)); fflush(stderr);
    for (;;) {
        struct pollfd peers[2] = {{fd, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
        int ready = SSL_pending(ssl) ? 1 : poll(peers, 2, 100);
        if (ready < 0) { if (errno == EINTR) continue; break; }
        if (SSL_pending(ssl) || (peers[0].revents & POLLIN)) {
            unsigned char input[65536];
            result = SSL_read(ssl, input, sizeof(input));
            if (result > 0) {
                if (!exact(STDOUT_FILENO, input, (size_t)result, 1)) break;
            } else {
                int error = SSL_get_error(ssl, result);
                if (error == SSL_ERROR_ZERO_RETURN) break;
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
                    SSL_free(ssl); goto socket_error;
                }
            }
        }
        if (peers[1].revents & (POLLIN | POLLHUP)) {
            uint32_t length;
            if (!exact(STDIN_FILENO, (unsigned char *)&length, 4, 0)) break;
            size_t size = ntohl(length);
            unsigned char output[4096];
            if (size < 1 || size > sizeof(output) || !exact(STDIN_FILENO, output, size, 0)) {
                SSL_free(ssl); goto socket_error;
            }
            deadline = now() + 5;
            while ((result = SSL_write(ssl, output, (int)size)) != (int)size) {
                if (!retry(ssl, result, fd, deadline)) { SSL_free(ssl); goto socket_error; }
            }
        }
    }
    SSL_free(ssl); close(fd); SSL_CTX_free(context); fclose(keys); return 0;
socket_error:
    perror("DTLS peer"); close(fd);
error:
    ERR_print_errors_fp(stderr); SSL_CTX_free(context); fclose(keys); return 1;
}
