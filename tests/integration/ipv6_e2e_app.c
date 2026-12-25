/* Standalone C99 SDK application helper for IPv6 + TLS/DTLS + E2E interop (PR-063).
 * Compiled directly by tests/integration/ipv6_secure_e2e_interop.py with -std=c99.
 * Implements the exact same line-oriented protocol as ipv6_e2e_app.rs.
 */
#define _POSIX_C_SOURCE 200809L
#include "someipx.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SERVICE_ID_VAL 0x6301u
#define INSTANCE_ID_VAL 1u
#define MAJOR_VAL 1u
#define MINOR_VAL 0u
#define EVENT_ID_VAL 0x8001u
#define MAX_HEX_PAYLOAD 8192u
#define EVENT_QUEUE_CAP 64u

static pthread_mutex_t g_out_lock = PTHREAD_MUTEX_INITIALIZER;

static const char *fmt_profile(sx_profile_check_status p) {
    switch (p) {
        case SX_E2E_UNPROTECTED: return "None";
        case SX_E2E_OK: return "Ok";
        case SX_E2E_OK_SOME_LOST: return "OkSomeLost";
        case SX_E2E_REPEATED: return "Repeated";
        case SX_E2E_WRONG_SEQUENCE: return "WrongSequence";
        case SX_E2E_NO_NEW_DATA: return "NoNewData";
        case SX_E2E_ERROR: return "Error";
        default: return "Unknown";
    }
}

static const char *fmt_state(sx_sm_state s) {
    switch (s) {
        case SX_SM_DISABLED: return "None";
        case SX_SM_NO_DATA: return "NoData";
        case SX_SM_INIT: return "Init";
        case SX_SM_VALID: return "Valid";
        case SX_SM_INVALID: return "Invalid";
        default: return "Unknown";
    }
}

static const char *fmt_err(sx_result r) {
    switch (r) {
        case SX_TRANSPORT: return "Transport";
        case SX_TIMEOUT: return "Timeout";
        case SX_UNAVAILABLE: return "Unavailable";
        case SX_CANCELLED: return "Cancelled";
        case SX_DISCONNECTED: return "Disconnected";
        case SX_INVALID_MESSAGE: return "InvalidMessage";
        case SX_INVALID_CONFIG: return "InvalidConfig";
        default: return "Other";
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t decode_hex(const char *hex, uint8_t *out, size_t max_out) {
    if (strcmp(hex, "-") == 0 || hex[0] == '\0') {
        return 0;
    }
    size_t slen = strlen(hex);
    assert(slen % 2 == 0);
    size_t bytes = slen / 2;
    assert(bytes <= max_out);
    for (size_t i = 0; i < bytes; ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        assert(hi >= 0 && lo >= 0);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return bytes;
}

static void print_hex_locked(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", (unsigned)data[i]);
    }
}

static struct timespec deadline_from_ms(uint64_t timeout_ms) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        abort();
    }
    ts.tv_sec += (time_t)(timeout_ms / 1000u);
    ts.tv_nsec += (long)((timeout_ms % 1000u) * 1000000u);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

static void on_provider_request(void *user, const sx_app_request *r, sx_response *out) {
    (void)user;
    pthread_mutex_lock(&g_out_lock);
    printf("REQ method=%u profile=%s state=%s len=%zu hex=",
           (unsigned)r->method,
           fmt_profile(r->e2e.profile),
           fmt_state(r->e2e.state),
           r->len);
    print_hex_locked(r->data, r->len);
    printf("\n");
    fflush(stdout);
    pthread_mutex_unlock(&g_out_lock);

    int32_t rc = sx_response_set(out, SX_RESPONSE, SX_RETURN_OK, r->data, r->len);
    assert(rc == SX_OK);
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int done;
    sx_result status;
} pub_waiter;

static void on_pub_complete(void *user, sx_result status) {
    pub_waiter *w = (pub_waiter *)user;
    pthread_mutex_lock(&w->mu);
    w->status = status;
    w->done = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

typedef struct {
    sx_e2e_status e2e;
    size_t len;
    uint8_t data[MAX_HEX_PAYLOAD];
} queued_event;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    queued_event items[EVENT_QUEUE_CAP];
    size_t head;
    size_t count;
} event_queue;

static void on_sub_status(void *user, const sx_subscription_status *s) {
    (void)user;
    (void)s;
}

static void on_consumer_event(void *user, const sx_event_notification *n) {
    event_queue *q = (event_queue *)user;
    assert(n->len <= MAX_HEX_PAYLOAD);
    pthread_mutex_lock(&q->mu);
    if (q->count < EVENT_QUEUE_CAP) {
        size_t idx = (q->head + q->count) % EVENT_QUEUE_CAP;
        q->items[idx].e2e = n->e2e;
        q->items[idx].len = n->len;
        if (n->len > 0) {
            memcpy(q->items[idx].data, n->data, n->len);
        }
        q->count += 1;
        pthread_cond_signal(&q->cv);
    }
    pthread_mutex_unlock(&q->mu);
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int done;
    sx_e2e_status e2e;
    sx_result_kind kind;
    sx_response_kind response_kind;
    sx_return_code return_code;
    sx_result error;
    size_t len;
    uint8_t data[MAX_HEX_PAYLOAD];
} call_waiter;

static void on_call_result(void *user, const sx_app_result *r) {
    call_waiter *w = (call_waiter *)user;
    assert(r->len <= MAX_HEX_PAYLOAD);
    pthread_mutex_lock(&w->mu);
    w->e2e = r->e2e;
    w->kind = r->kind;
    w->response_kind = r->response_kind;
    w->return_code = r->return_code;
    w->error = r->error;
    w->len = r->len;
    if (r->len > 0 && r->data != NULL) {
        memcpy(w->data, r->data, r->len);
    }
    w->done = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

static char *read_file_text(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    assert(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    assert(sz >= 0);
    assert(fseek(f, 0, SEEK_SET) == 0);
    char *buf = (char *)malloc((size_t)sz + 1u);
    assert(buf != NULL);
    size_t got = fread(buf, 1, (size_t)sz, f);
    assert(got == (size_t)sz);
    buf[sz] = '\0';
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void strip_newline(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) {
        s[n - 1] = '\0';
        n -= 1;
    }
}

static void run_provider(sx_app *app) {
    sx_service_id svc = { SERVICE_ID_VAL, INSTANCE_ID_VAL, MAJOR_VAL, MINOR_VAL };
    for (uint32_t m = 1; m <= 3; ++m) {
        assert(sx_app_register_request_handler(app, svc, m, on_provider_request, NULL) == SX_OK);
    }
    assert(sx_app_offer_service(app, svc) == SX_OK);
    pthread_mutex_lock(&g_out_lock);
    puts("READY");
    fflush(stdout);
    pthread_mutex_unlock(&g_out_lock);

    char *line = (char *)malloc(20000u);
    uint8_t *payload = (uint8_t *)malloc(MAX_HEX_PAYLOAD);
    assert(line != NULL && payload != NULL);

    while (fgets(line, 20000, stdin) != NULL) {
        strip_newline(line);
        if (line[0] == '\0') continue;
        if (strcmp(line, "QUIT") == 0) break;
        if (strncmp(line, "PUB ", 4) == 0) {
            size_t len = decode_hex(line + 4, payload, MAX_HEX_PAYLOAD);
            pub_waiter w;
            pthread_mutex_init(&w.mu, NULL);
            pthread_cond_init(&w.cv, NULL);
            w.done = 0;
            w.status = SX_INTERNAL;
            assert(sx_app_publish_event(app, svc, EVENT_ID_VAL, payload, len, on_pub_complete, &w) == SX_OK);
            struct timespec dl = deadline_from_ms(5000);
            pthread_mutex_lock(&w.mu);
            while (!w.done) {
                assert(pthread_cond_timedwait(&w.cv, &w.mu, &dl) == 0);
            }
            assert(w.status == SX_OK);
            pthread_mutex_unlock(&w.mu);
            pthread_cond_destroy(&w.cv);
            pthread_mutex_destroy(&w.mu);

            pthread_mutex_lock(&g_out_lock);
            puts("PUB_OK");
            fflush(stdout);
            pthread_mutex_unlock(&g_out_lock);
        } else {
            fprintf(stderr, "unknown C99 provider command: %s\n", line);
            abort();
        }
    }

    free(payload);
    free(line);
    (void)sx_app_stop_offer_service(app, svc);
    assert(sx_app_deinit(app) == SX_OK);
    pthread_mutex_lock(&g_out_lock);
    puts("BYE");
    fflush(stdout);
    pthread_mutex_unlock(&g_out_lock);
}

static void run_consumer(sx_app *app) {
    event_queue eq;
    pthread_mutex_init(&eq.mu, NULL);
    pthread_cond_init(&eq.cv, NULL);
    eq.head = 0;
    eq.count = 0;

    sx_service_token *token = NULL;
    int subscribed = 0;

    pthread_mutex_lock(&g_out_lock);
    puts("CONNECTED");
    fflush(stdout);
    pthread_mutex_unlock(&g_out_lock);

    char *line = (char *)malloc(20000u);
    uint8_t *payload = (uint8_t *)malloc(MAX_HEX_PAYLOAD);
    assert(line != NULL && payload != NULL);

    while (fgets(line, 20000, stdin) != NULL) {
        strip_newline(line);
        if (line[0] == '\0') continue;
        if (strcmp(line, "QUIT") == 0) break;

        if (strncmp(line, "RESOLVE ", 8) == 0) {
            unsigned long timeout_ms = strtoul(line + 8, NULL, 10);
            sx_service_match m = { SERVICE_ID_VAL, INSTANCE_ID_VAL, MAJOR_VAL, 0, SX_MINOR_EXACT, MINOR_VAL, NULL, 0 };
            int32_t rc = sx_app_resolve_service(app, m, (uint64_t)timeout_ms, &token);
            pthread_mutex_lock(&g_out_lock);
            if (rc == SX_OK && token != NULL) {
                puts("RESOLVED");
            } else {
                printf("RESOLVE_ERR %s\n", fmt_err((sx_result)rc));
            }
            fflush(stdout);
            pthread_mutex_unlock(&g_out_lock);
        } else if (strncmp(line, "SUB ", 4) == 0) {
            unsigned long timeout_ms = strtoul(line + 4, NULL, 10);
            assert(token != NULL);
            assert(sx_app_subscribe(app, token, EVENT_ID_VAL, on_consumer_event, on_sub_status, &eq) == SX_OK);
            assert(sx_app_subscribe_wait_active(app, token, EVENT_ID_VAL, (uint64_t)timeout_ms) == SX_OK);
            subscribed = 1;
            pthread_mutex_lock(&g_out_lock);
            puts("SUB_ACTIVE");
            fflush(stdout);
            pthread_mutex_unlock(&g_out_lock);
        } else if (strncmp(line, "NEXT_EVENT ", 11) == 0) {
            unsigned long timeout_ms = strtoul(line + 11, NULL, 10);
            struct timespec dl = deadline_from_ms((uint64_t)timeout_ms);
            queued_event item;
            int got = 0;
            pthread_mutex_lock(&eq.mu);
            while (eq.count == 0) {
                int wrc = pthread_cond_timedwait(&eq.cv, &eq.mu, &dl);
                if (wrc == ETIMEDOUT) break;
                assert(wrc == 0);
            }
            if (eq.count > 0) {
                item = eq.items[eq.head];
                eq.head = (eq.head + 1u) % EVENT_QUEUE_CAP;
                eq.count -= 1u;
                got = 1;
            }
            pthread_mutex_unlock(&eq.mu);

            pthread_mutex_lock(&g_out_lock);
            if (got) {
                printf("EVENT profile=%s state=%s len=%zu hex=",
                       fmt_profile(item.e2e.profile),
                       fmt_state(item.e2e.state),
                       item.len);
                print_hex_locked(item.data, item.len);
                printf("\n");
            } else {
                puts("EVENT_TIMEOUT");
            }
            fflush(stdout);
            pthread_mutex_unlock(&g_out_lock);
        } else if (strncmp(line, "CALL_HEX ", 9) == 0) {
            char *p = line + 9;
            char *end1 = NULL;
            unsigned long method = strtoul(p, &end1, 10);
            assert(end1 != NULL && *end1 == ' ');
            char *end2 = NULL;
            unsigned long timeout_ms = strtoul(end1 + 1, &end2, 10);
            assert(end2 != NULL && *end2 == ' ');
            const char *hex_str = end2 + 1;
            size_t len = decode_hex(hex_str, payload, MAX_HEX_PAYLOAD);
            assert(token != NULL);

            call_waiter cw;
            memset(&cw, 0, sizeof(cw));
            pthread_mutex_init(&cw.mu, NULL);
            pthread_cond_init(&cw.cv, NULL);

            uint64_t req_id = 0;
            assert(sx_app_call_with(app, token, (uint16_t)method, payload, len,
                                    (uint64_t)timeout_ms, 0, on_call_result, &cw, &req_id) == SX_OK);
            struct timespec dl = deadline_from_ms((uint64_t)timeout_ms + 3000u);
            pthread_mutex_lock(&cw.mu);
            while (!cw.done) {
                assert(pthread_cond_timedwait(&cw.cv, &cw.mu, &dl) == 0);
            }
            pthread_mutex_unlock(&cw.mu);

            pthread_mutex_lock(&g_out_lock);
            if (cw.kind == SX_RESULT_RESPONSE) {
                printf("CALL_RESP method=%lu kind=%s rc=%u profile=%s state=%s len=%zu hex=",
                       method,
                       cw.response_kind == SX_ERROR ? "Error" : "Response",
                       (unsigned)cw.return_code,
                       fmt_profile(cw.e2e.profile),
                       fmt_state(cw.e2e.state),
                       cw.len);
                print_hex_locked(cw.data, cw.len);
                printf("\n");
            } else {
                printf("CALL_ERR method=%lu err=%s profile=%s state=%s\n",
                       method,
                       fmt_err(cw.error),
                       fmt_profile(cw.e2e.profile),
                       fmt_state(cw.e2e.state));
            }
            fflush(stdout);
            pthread_mutex_unlock(&g_out_lock);

            pthread_cond_destroy(&cw.cv);
            pthread_mutex_destroy(&cw.mu);
        } else {
            fprintf(stderr, "unknown C99 consumer command: %s\n", line);
            abort();
        }
    }

    free(payload);
    free(line);
    if (subscribed && token != NULL) {
        (void)sx_app_unsubscribe(app, token, EVENT_ID_VAL);
    }
    if (token != NULL) {
        (void)sx_app_release_service(app, token);
    }
    pthread_cond_destroy(&eq.cv);
    pthread_mutex_destroy(&eq.mu);
    assert(sx_app_deinit(app) == SX_OK);
    pthread_mutex_lock(&g_out_lock);
    puts("BYE");
    fflush(stdout);
    pthread_mutex_unlock(&g_out_lock);
}

int main(int argc, char **argv) {
    assert(argc == 4);
    const char *role = argv[1];
    const char *sock_path = argv[2];
    size_t cfg_len = 0;
    char *cfg = read_file_text(argv[3], &cfg_len);
    char app_name[32];
    snprintf(app_name, sizeof(app_name), "c99-%s", role);

    sx_app *app = NULL;
    int32_t rc = sx_app_connect((const uint8_t *)sock_path, strlen(sock_path),
                                (const uint8_t *)app_name, strlen(app_name),
                                (const uint8_t *)cfg, cfg_len, &app);
    assert(rc == SX_OK && app != NULL);
    free(cfg);

    if (strcmp(role, "provider") == 0) {
        run_provider(app);
    } else if (strcmp(role, "consumer") == 0) {
        run_consumer(app);
    } else {
        abort();
    }
    return 0;
}
