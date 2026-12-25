/* Standalone non-someipx OpenSSL DTLS 1.2 datagram bridge over IPv6.
 *
 * Links ONLY against OpenSSL (-lssl -lcrypto); does not include or link any
 * someipx headers or libraries. Preserves exact datagram boundaries on pipes
 * via u32 big-endian length-prefixed records on both stdin and stdout:
 *   stdin  -> [u32 BE len][len bytes] -> single SSL_write() DTLS datagram
 *   stdout <- [u32 BE len][len bytes] <- single SSL_read()  DTLS datagram
 *
 * Modes:
 *   client <bind_ipv6> <bind_port> <peer_ipv6> <peer_port> <ca_pem> <verify_host|->
 *   server <bind_ipv6> <bind_port> <cert_pem> <key_pem>
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double monotonic_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        abort();
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static int io_exact(int fd, unsigned char *buf, size_t len, int is_write) {
    while (len > 0) {
        ssize_t n = is_write ? write(fd, buf, len) : read(fd, buf, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return 0;
        }
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return 1;
}

static int parse_ipv6_addr(const char *spec, uint16_t port, struct sockaddr_in6 *out) {
    char addr_buf[128];
    const char *percent = strchr(spec, '%');
    memset(out, 0, sizeof(*out));
    out->sin6_family = AF_INET6;
    out->sin6_port = htons(port);
    if (percent != NULL) {
        size_t addr_len = (size_t)(percent - spec);
        if (addr_len == 0 || addr_len >= sizeof(addr_buf)) {
            return 0;
        }
        memcpy(addr_buf, spec, addr_len);
        addr_buf[addr_len] = '\0';
        unsigned int scope = if_nametoindex(percent + 1);
        if (scope == 0) {
            char *end = NULL;
            unsigned long numeric = strtoul(percent + 1, &end, 10);
            if (*end != '\0' || numeric == 0 || numeric > 0xFFFFFFFFUL) {
                return 0;
            }
            scope = (unsigned int)numeric;
        }
        out->sin6_scope_id = scope;
    } else {
        if (strlen(spec) >= sizeof(addr_buf)) {
            return 0;
        }
        strcpy(addr_buf, spec);
    }
    return inet_pton(AF_INET6, addr_buf, &out->sin6_addr) == 1;
}

static int wait_ssl_retry(SSL *ssl, int rc, int fd, double deadline) {
    int err = SSL_get_error(ssl, rc);
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        return 0;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = (short)(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT);
    pfd.revents = 0;
    int ready = poll(&pfd, 1, 50);
    if (ready < 0 && errno != EINTR) {
        return 0;
    }
    if (DTLSv1_handle_timeout(ssl) < 0) {
        return 0;
    }
    return monotonic_seconds() < deadline;
}

static int pump_datagrams(SSL *ssl, int fd) {
    unsigned char rx_buf[65536];
    unsigned char tx_buf[65536];
    for (;;) {
        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = STDIN_FILENO;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int has_pending = SSL_pending(ssl) > 0;
        if (!has_pending) {
            int ready = poll(pfds, 2, 50);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return 1;
            }
            (void)DTLSv1_handle_timeout(ssl);
        }

        if (has_pending || (pfds[0].revents & POLLIN)) {
            for (;;) {
                int n = SSL_read(ssl, rx_buf, (int)sizeof(rx_buf));
                if (n > 0) {
                    uint32_t net_len = htonl((uint32_t)n);
                    if (!io_exact(STDOUT_FILENO, (unsigned char *)&net_len, 4, 1) ||
                        !io_exact(STDOUT_FILENO, rx_buf, (size_t)n, 1)) {
                        return 0;
                    }
                    if (!SSL_pending(ssl)) {
                        break;
                    }
                } else {
                    int err = SSL_get_error(ssl, n);
                    if (err == SSL_ERROR_ZERO_RETURN) {
                        return 0;
                    }
                    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                        break;
                    }
                    ERR_print_errors_fp(stderr);
                    return 1;
                }
            }
        }

        if (pfds[1].revents & (POLLIN | POLLHUP)) {
            uint32_t net_len = 0;
            if (!io_exact(STDIN_FILENO, (unsigned char *)&net_len, 4, 0)) {
                (void)SSL_shutdown(ssl);
                return 0;
            }
            uint32_t frame_len = ntohl(net_len);
            if (frame_len == 0 || frame_len > sizeof(tx_buf)) {
                fprintf(stderr, "invalid outbound DTLS frame length %u\n", frame_len);
                return 1;
            }
            if (!io_exact(STDIN_FILENO, tx_buf, (size_t)frame_len, 0)) {
                return 1;
            }
            double deadline = monotonic_seconds() + 5.0;
            int written;
            while ((written = SSL_write(ssl, tx_buf, (int)frame_len)) != (int)frame_len) {
                if (!wait_ssl_retry(ssl, written, fd, deadline)) {
                    ERR_print_errors_fp(stderr);
                    return 1;
                }
            }
        }
    }
}

static int run_client(int argc, char **argv) {
    if (argc != 8) {
        fprintf(stderr, "usage: %s client <bind_ip6> <bind_port> <peer_ip6> <peer_port> <ca_pem> <host|->\n", argv[0]);
        return 2;
    }
    uint16_t bind_port = (uint16_t)strtoul(argv[3], NULL, 10);
    uint16_t peer_port = (uint16_t)strtoul(argv[5], NULL, 10);
    const char *ca_file = argv[6];
    const char *verify_host = argv[7];

    struct sockaddr_in6 local_addr, peer_addr;
    if (!parse_ipv6_addr(argv[2], bind_port, &local_addr) ||
        !parse_ipv6_addr(argv[4], peer_port, &peer_addr)) {
        fprintf(stderr, "invalid IPv6 address argument\n");
        return 2;
    }

    SSL_CTX *ctx = SSL_CTX_new(DTLS_client_method());
    if (!ctx ||
        !SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) ||
        !SSL_CTX_load_verify_locations(ctx, ca_file, NULL)) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }
    int buf_bytes = 2 * 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_bytes, sizeof(buf_bytes));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_bytes, sizeof(buf_bytes));

    if (bind(fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) != 0 ||
        connect(fd, (struct sockaddr *)&peer_addr, sizeof(peer_addr)) != 0 ||
        fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
        perror("bind/connect");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    struct sockaddr_in6 bound;
    socklen_t bound_len = sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &bound_len) != 0) {
        perror("getsockname");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL *ssl = SSL_new(ctx);
    BIO *bio = ssl ? BIO_new_dgram(fd, BIO_NOCLOSE) : NULL;
    if (!ssl || !bio) {
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &peer_addr);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
    if (SSL_set_mtu(ssl, 1400) <= 0) {
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    if (strcmp(verify_host, "-") != 0) {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (!X509_VERIFY_PARAM_set1_host(param, verify_host, 0)) {
            SSL_free(ssl);
            close(fd);
            SSL_CTX_free(ctx);
            return 1;
        }
        (void)SSL_set_tlsext_host_name(ssl, verify_host);
    }

    double deadline = monotonic_seconds() + 6.0;
    int rc;
    while ((rc = SSL_connect(ssl)) != 1) {
        if (!wait_ssl_retry(ssl, rc, fd, deadline)) {
            long verify_res = SSL_get_verify_result(ssl);
            fprintf(stderr, "HANDSHAKE_FAILED verify=%ld (%s)\n",
                    verify_res, X509_verify_cert_error_string(verify_res));
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            SSL_CTX_free(ctx);
            return 1;
        }
    }

    fprintf(stderr, "ESTABLISHED %u\n", (unsigned)ntohs(bound.sin6_port));
    fflush(stderr);

    int status = pump_datagrams(ssl, fd);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return status;
}

static int run_server(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s server <bind_ip6> <bind_port> <cert_pem> <key_pem>\n", argv[0]);
        return 2;
    }
    uint16_t bind_port = (uint16_t)strtoul(argv[3], NULL, 10);
    const char *cert_file = argv[4];
    const char *key_file = argv[5];

    struct sockaddr_in6 local_addr, peer_addr;
    if (!parse_ipv6_addr(argv[2], bind_port, &local_addr)) {
        fprintf(stderr, "invalid IPv6 bind address\n");
        return 2;
    }

    SSL_CTX *ctx = SSL_CTX_new(DTLS_server_method());
    if (!ctx ||
        !SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) ||
        !SSL_CTX_use_certificate_chain_file(ctx, cert_file) ||
        !SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx)) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }
    int buf_bytes = 2 * 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_bytes, sizeof(buf_bytes));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_bytes, sizeof(buf_bytes));

    if (bind(fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) != 0) {
        perror("bind");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    struct sockaddr_in6 bound;
    socklen_t bound_len = sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &bound_len) != 0) {
        perror("getsockname");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    fprintf(stderr, "READY %u\n", (unsigned)ntohs(bound.sin6_port));
    fflush(stderr);

    struct pollfd initial_pfd = { fd, POLLIN, 0 };
    if (poll(&initial_pfd, 1, 12000) <= 0) {
        fprintf(stderr, "DTLS server timed out waiting for ClientHello\n");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    unsigned char peek_byte = 0;
    socklen_t peer_len = sizeof(peer_addr);
    memset(&peer_addr, 0, sizeof(peer_addr));
    if (recvfrom(fd, &peek_byte, 1, MSG_PEEK, (struct sockaddr *)&peer_addr, &peer_len) < 0 ||
        connect(fd, (struct sockaddr *)&peer_addr, peer_len) != 0 ||
        fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
        perror("recvfrom/connect");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL *ssl = SSL_new(ctx);
    BIO *bio = ssl ? BIO_new_dgram(fd, BIO_NOCLOSE) : NULL;
    if (!ssl || !bio) {
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &peer_addr);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
    if (SSL_set_mtu(ssl, 1400) <= 0) {
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    double deadline = monotonic_seconds() + 6.0;
    int rc;
    while ((rc = SSL_accept(ssl)) != 1) {
        if (!wait_ssl_retry(ssl, rc, fd, deadline)) {
            fprintf(stderr, "HANDSHAKE_FAILED\n");
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            SSL_CTX_free(ctx);
            return 1;
        }
    }

    fprintf(stderr, "ESTABLISHED %u\n", (unsigned)ntohs(peer_addr.sin6_port));
    fflush(stderr);

    int status = pump_datagrams(ssl, fd);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return status;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    if (strcmp(argv[1], "client") == 0) {
        return run_client(argc, argv);
    }
    if (strcmp(argv[1], "server") == 0) {
        return run_server(argc, argv);
    }
    return 2;
}
