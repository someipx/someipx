/* Multi-role C99 test harness driven over stdin/stdout by direct_rr.py. */
#define _POSIX_C_SOURCE 200809L
#include "someipx.h"

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_TOKENS 64
#define MAX_HANDLERS 8192
#define MAX_DEFERRED 8192
#define MAX_GATES 16
#define MAX_CTX_TRACK 65536
#define MAX_ERR_CODES 32
#define MAX_WATCHES 16

typedef enum {
    MODE_ECHO = 0,
    MODE_CODE = 1,
    MODE_ERROR = 2,
    MODE_DEFER = 3,
    MODE_BLOCK_ECHO = 4,
    MODE_BLOCK_DEFER = 5,
    MODE_DROP = 6
} handler_mode;

typedef struct {
    int used;
    uint16_t service_id;
    uint16_t instance_id;
    uint8_t major;
    uint16_t method;
    handler_mode mode;
    uint32_t arg;
} handler_cfg;

typedef struct {
    int used;
    sx_deferred_response *handle;
    uint16_t service_id;
    uint16_t method;
    uint8_t *payload;
    size_t len;
} deferred_slot;

typedef struct {
    int open;
    uint64_t waiters;
    pthread_cond_t cond;
} gate_t;

typedef struct {
    pthread_mutex_t out_lock;
    pthread_mutex_t lock;
    pthread_cond_t result_cond;
    pthread_cond_t defer_cond;

    sx_app *app;
    sx_service_token *tokens[MAX_TOKENS];
    sx_watch_id watches[MAX_WATCHES];
    handler_cfg *handlers;
    size_t handler_count;
    deferred_slot *deferred;
    uint64_t deferred_total;
    uint64_t deferred_active;
    uint64_t request_total;
    gate_t gates[MAX_GATES];

    int result_verbose;
    int defer_verbose;
    int result_gate; /* -1 for none */
    int watch_verbose;
    int release_in_cb_slot; /* -1 for none */

    uint64_t result_total;
    uint64_t result_ok;
    uint64_t result_nonzero_resp;
    uint64_t result_err_resp;
    uint64_t result_sent;
    uint64_t result_failed;
    uint64_t result_dup;
    uint64_t err_counts[MAX_ERR_CODES]; /* index = -sx_result */
    uint8_t *ctx_seen;
    uint64_t last_req_id;
    uint64_t last_data_loss;
    int last_cb_status;
    uint64_t cb_done_count;
} app_state;

static app_state g;

static void emit(const char *fmt, ...) {
    va_list ap;
    pthread_mutex_lock(&g.out_lock);
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
    pthread_mutex_unlock(&g.out_lock);
}

static int err_index(int32_t code) {
    if (code >= 0) {
        return 0;
    }
    int idx = -code;
    return (idx < MAX_ERR_CODES) ? idx : (MAX_ERR_CODES - 1);
}

static void record_deadline(struct timespec *ts, uint64_t timeout_ms) {
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(timeout_ms / 1000U);
    ts->tv_nsec += (long)((timeout_ms % 1000U) * 1000000UL);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static int parse_payload(const char *spec, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    if (strcmp(spec, "empty") == 0) {
        return 0;
    }
    if (strncmp(spec, "fill:", 5) == 0) {
        unsigned long len = 0;
        unsigned int byte_val = 0;
        if (sscanf(spec + 5, "%lu:%x", &len, &byte_val) != 2) {
            return -1;
        }
        if (len == 0) {
            return 0;
        }
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) {
            return -1;
        }
        memset(buf, (int)(byte_val & 0xFFU), len);
        *out_buf = buf;
        *out_len = (size_t)len;
        return 0;
    }
    if (strncmp(spec, "hex:", 4) == 0) {
        const char *hex = spec + 4;
        size_t hlen = strlen(hex);
        if (hlen % 2 != 0) {
            return -1;
        }
        size_t len = hlen / 2;
        if (len == 0) {
            return 0;
        }
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) {
            return -1;
        }
        for (size_t i = 0; i < len; ++i) {
            int hi = hex_nibble(hex[i * 2]);
            int lo = hex_nibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                free(buf);
                return -1;
            }
            buf[i] = (uint8_t)((hi << 4) | lo);
        }
        *out_buf = buf;
        *out_len = len;
        return 0;
    }
    if (strncmp(spec, "ascii:", 6) == 0) {
        const char *s = spec + 6;
        size_t len = strlen(s);
        if (len == 0) {
            return 0;
        }
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) {
            return -1;
        }
        memcpy(buf, s, len);
        *out_buf = buf;
        *out_len = len;
        return 0;
    }
    return -1;
}

static void format_preview(const uint8_t *data, size_t len, char *out, size_t out_cap) {
    size_t n = len;
    if (n > 16) {
        n = 16;
    }
    if (n * 2 + 1 > out_cap) {
        n = (out_cap - 1) / 2;
    }
    for (size_t i = 0; i < n; ++i) {
        snprintf(out + i * 2, 3, "%02x", data[i]);
    }
    out[n * 2] = '\0';
}

static void wait_gate(int gate_id) {
    if (gate_id < 0 || gate_id >= MAX_GATES) {
        return;
    }
    pthread_mutex_lock(&g.lock);
    g.gates[gate_id].waiters += 1;
    emit("GATE_WAITING %d %" PRIu64, gate_id, g.gates[gate_id].waiters);
    while (!g.gates[gate_id].open) {
        pthread_cond_wait(&g.gates[gate_id].cond, &g.lock);
    }
    pthread_mutex_unlock(&g.lock);
}

static handler_cfg *find_or_add_handler(uint16_t sid, uint16_t inst, uint8_t major, uint16_t method, int create) {
    for (size_t i = 0; i < g.handler_count; ++i) {
        handler_cfg *h = &g.handlers[i];
        if (h->used && h->service_id == sid && h->instance_id == inst &&
            h->major == major && h->method == method) {
            return h;
        }
    }
    if (!create) {
        return NULL;
    }
    for (size_t i = 0; i < MAX_HANDLERS; ++i) {
        if (!g.handlers[i].used) {
            g.handlers[i].used = 1;
            g.handlers[i].service_id = sid;
            g.handlers[i].instance_id = inst;
            g.handlers[i].major = major;
            g.handlers[i].method = method;
            if (i + 1 > g.handler_count) {
                g.handler_count = i + 1;
            }
            return &g.handlers[i];
        }
    }
    return NULL;
}

static int store_deferred(sx_deferred_response *handle, uint16_t sid, uint16_t method,
                          const uint8_t *data, size_t len) {
    int slot = -1;
    uint8_t *copy = NULL;
    if (len > 0) {
        copy = (uint8_t *)malloc(len);
        if (!copy) {
            return -1;
        }
        memcpy(copy, data, len);
    }
    pthread_mutex_lock(&g.lock);
    for (int i = 0; i < MAX_DEFERRED; ++i) {
        if (!g.deferred[i].used) {
            slot = i;
            g.deferred[i].used = 1;
            g.deferred[i].handle = handle;
            g.deferred[i].service_id = sid;
            g.deferred[i].method = method;
            g.deferred[i].payload = copy;
            g.deferred[i].len = len;
            g.deferred_total += 1;
            g.deferred_active += 1;
            pthread_cond_broadcast(&g.defer_cond);
            break;
        }
    }
    pthread_mutex_unlock(&g.lock);
    if (slot < 0) {
        free(copy);
    }
    return slot;
}

static void on_request(void *user, const sx_app_request *req, sx_response *out) {
    (void)user;
    handler_mode mode = MODE_ECHO;
    uint32_t arg = 0;
    int defer_verbose = 1;

    pthread_mutex_lock(&g.lock);
    g.request_total += 1;
    defer_verbose = g.defer_verbose;
    handler_cfg *h = find_or_add_handler(req->service.service_id, req->service.instance_id,
                                         req->service.major, req->method, 0);
    if (h) {
        mode = h->mode;
        arg = h->arg;
    }
    pthread_mutex_unlock(&g.lock);

    if (mode == MODE_BLOCK_ECHO) {
        wait_gate((int)arg);
        mode = MODE_ECHO;
    } else if (mode == MODE_BLOCK_DEFER) {
        wait_gate((int)arg);
        mode = MODE_DEFER;
    }

    if (mode == MODE_ECHO) {
        (void)sx_response_set(out, SX_RESPONSE, SX_RETURN_OK, req->data, req->len);
    } else if (mode == MODE_CODE) {
        (void)sx_response_set(out, SX_RESPONSE, (sx_return_code)arg, req->data, req->len);
    } else if (mode == MODE_ERROR) {
        (void)sx_response_set(out, SX_ERROR, (sx_return_code)arg, req->data, req->len);
    } else if (mode == MODE_DEFER) {
        sx_deferred_response *dh = NULL;
        int32_t rc = sx_response_defer(out, &dh);
        if (rc != SX_OK) {
            emit("DEFER_ERR %d", (int)rc);
            return;
        }
        int slot = store_deferred(dh, req->service.service_id, req->method, req->data, req->len);
        if (slot < 0) {
            (void)sx_deferred_response_complete(dh, SX_ERROR, SX_RETURN_NOT_READY, NULL, 0);
            (void)sx_deferred_response_release(dh);
            emit("DEFER_TABLE_FULL");
            return;
        }
        if (defer_verbose) {
            char preview[40];
            format_preview(req->data, req->len, preview, sizeof(preview));
            emit("DEFERRED %d %u %u %zu %s req=%" PRIu64 " deadline=%" PRIu64,
                 slot, (unsigned)req->service.service_id,
                 (unsigned)req->method, req->len, preview[0] ? preview : "-",
                 g.request_total, req->context.deadline_unix_ms);
        }
    } else if (mode == MODE_DROP) {
        /* Leave response unanswered to test default fallback. */
    }
}

static void on_result(void *user, const sx_app_result *res) {
    (void)user;
    int gate = -1;
    int verbose = 1;
    uint8_t seen = 0;

    pthread_mutex_lock(&g.lock);
    gate = g.result_gate;
    verbose = g.result_verbose;
    pthread_mutex_unlock(&g.lock);

    if (gate >= 0) {
        wait_gate(gate);
    }

    int rel_slot = -1;
    sx_service_token *rel_tok = NULL;
    pthread_mutex_lock(&g.lock);
    if (g.release_in_cb_slot >= 0 && g.release_in_cb_slot < MAX_TOKENS) {
        rel_slot = g.release_in_cb_slot;
        g.release_in_cb_slot = -1;
        rel_tok = g.tokens[rel_slot];
    }
    pthread_mutex_unlock(&g.lock);
    if (rel_tok) {
        int32_t rel_rc = sx_app_release_service(g.app, rel_tok);
        if (rel_rc == SX_OK) {
            pthread_mutex_lock(&g.lock);
            if (g.tokens[rel_slot] == rel_tok) {
                g.tokens[rel_slot] = NULL;
            }
            pthread_mutex_unlock(&g.lock);
        }
        emit("CB_RELEASE_RESULT %d %d", rel_slot, (int)rel_rc);
    }

    pthread_mutex_lock(&g.lock);
    g.result_total += 1;
    if (res->context < MAX_CTX_TRACK) {
        if (g.ctx_seen[res->context] < 255) {
            g.ctx_seen[res->context] += 1;
        }
        seen = g.ctx_seen[res->context];
        if (seen > 1) {
            g.result_dup += 1;
        }
    }
    if (res->kind == SX_RESULT_RESPONSE) {
        if (res->response_kind == SX_RESPONSE && res->return_code == SX_RETURN_OK) {
            g.result_ok += 1;
        } else if (res->response_kind == SX_RESPONSE) {
            g.result_nonzero_resp += 1;
        } else {
            g.result_err_resp += 1;
        }
    } else if (res->kind == SX_RESULT_SENT) {
        g.result_sent += 1;
    } else {
        g.result_failed += 1;
        g.err_counts[err_index((int32_t)res->error)] += 1;
    }
    pthread_cond_broadcast(&g.result_cond);
    pthread_mutex_unlock(&g.lock);

    if (seen > 1) {
        emit("DUP_RESULT %" PRIu64 " %" PRIu64 " %u", res->context, res->request_id, (unsigned)seen);
    }
    if (verbose) {
        char preview[40];
        format_preview(res->data, res->len, preview, sizeof(preview));
        emit("RESULT req=%" PRIu64 " ctx=%" PRIu64 " kind=%d rkind=%d rc=%u err=%d len=%zu preview=%s",
             res->request_id, res->context, (int)res->kind, (int)res->response_kind,
             (unsigned)res->return_code, (int)res->error, res->len,
             preview[0] ? preview : "-");
    }
}

static void on_completion(void *user, sx_result status) {
    (void)user;
    pthread_mutex_lock(&g.lock);
    g.last_cb_status = (int)status;
    g.cb_done_count += 1;
    pthread_mutex_unlock(&g.lock);
    emit("POST_DONE %d", (int)status);
}

static void on_event(void *user, const sx_event_notification *ev) {
    (void)user;
    emit("EVENT %u %zu", (unsigned)ev->event, ev->len);
}

static void on_subscription(void *user, const sx_subscription_status *st) {
    (void)user;
    emit("SUB_STATUS kind=%u state=%u err=%d", (unsigned)st->kind, (unsigned)st->state, (int)st->error);
}

static void on_availability(void *user, const sx_service_availability *av) {
    int wid = (int)(intptr_t)user;
    int verbose = 1;
    pthread_mutex_lock(&g.lock);
    verbose = g.watch_verbose;
    pthread_mutex_unlock(&g.lock);
    if (verbose) {
        emit("AVAIL watch=%d kind=%d sid=%u inst=%u major=%u minor=%u err=%d",
             wid, (int)av->kind, (unsigned)av->service.service_id,
             (unsigned)av->service.instance_id, (unsigned)av->service.major,
             (unsigned)av->service.minor, (int)av->error);
    }
}

static void on_data_loss(void *user, uint64_t dropped) {
    (void)user;
    pthread_mutex_lock(&g.lock);
    g.last_data_loss += dropped;
    pthread_mutex_unlock(&g.lock);
    emit("DATA_LOSS %" PRIu64, dropped);
}

static void print_result_stats(const char *prefix) {
    char codes[256];
    size_t pos = 0;
    codes[0] = '\0';
    pthread_mutex_lock(&g.lock);
    for (int i = 1; i < MAX_ERR_CODES; ++i) {
        if (g.err_counts[i] > 0 && pos + 24 < sizeof(codes)) {
            int n = snprintf(codes + pos, sizeof(codes) - pos, "%s%d:%" PRIu64,
                             pos ? "," : "", -i, g.err_counts[i]);
            if (n > 0) {
                pos += (size_t)n;
            }
        }
    }
    emit("%s total=%" PRIu64 " ok=%" PRIu64 " nz=%" PRIu64 " eresp=%" PRIu64
         " sent=%" PRIu64 " fail=%" PRIu64 " dup=%" PRIu64 " codes=%s",
         prefix, g.result_total, g.result_ok, g.result_nonzero_resp,
         g.result_err_resp, g.result_sent, g.result_failed, g.result_dup,
         codes[0] ? codes : "none");
    pthread_mutex_unlock(&g.lock);
}

static int parse_mode(const char *name, handler_mode *out) {
    if (strcmp(name, "echo") == 0) {
        *out = MODE_ECHO;
    } else if (strcmp(name, "code") == 0) {
        *out = MODE_CODE;
    } else if (strcmp(name, "error") == 0) {
        *out = MODE_ERROR;
    } else if (strcmp(name, "defer") == 0) {
        *out = MODE_DEFER;
    } else if (strcmp(name, "block_echo") == 0) {
        *out = MODE_BLOCK_ECHO;
    } else if (strcmp(name, "block_defer") == 0) {
        *out = MODE_BLOCK_DEFER;
    } else if (strcmp(name, "drop") == 0) {
        *out = MODE_DROP;
    } else {
        return -1;
    }
    return 0;
}

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t got = (sz > 0) ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[got] = '\0';
    *out_len = got;
    return buf;
}

static void handle_command(char *line) {
    char *toks[16];
    int ntok = 0;
    char *save = NULL;
    char *tok = strtok_r(line, " \t\r\n", &save);
    while (tok && ntok < 16) {
        toks[ntok++] = tok;
        tok = strtok_r(NULL, " \t\r\n", &save);
    }
    if (ntok == 0) {
        return;
    }
    const char *cmd = toks[0];

    if (strcmp(cmd, "HANDLER") == 0 && ntok >= 6) {
        uint16_t sid = (uint16_t)strtoul(toks[1], NULL, 0);
        uint16_t inst = (uint16_t)strtoul(toks[2], NULL, 0);
        uint8_t major = (uint8_t)strtoul(toks[3], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[4], NULL, 0);
        handler_mode mode = MODE_ECHO;
        uint32_t arg = (ntok >= 7) ? (uint32_t)strtoul(toks[6], NULL, 0) : 0;
        if (parse_mode(toks[5], &mode) != 0) {
            emit("ERR -1 bad_mode");
            return;
        }
        pthread_mutex_lock(&g.lock);
        handler_cfg *h = find_or_add_handler(sid, inst, major, method, 1);
        if (!h) {
            pthread_mutex_unlock(&g.lock);
            emit("ERR -14 handler_table_full");
            return;
        }
        h->mode = mode;
        h->arg = arg;
        pthread_mutex_unlock(&g.lock);
        sx_service_id s = { sid, inst, major, 0 };
        int32_t rc = sx_app_register_request_handler(g.app, s, method, on_request, NULL);
        emit("HANDLER_RESULT %u %d", (unsigned)method, (int)rc);
    } else if (strcmp(cmd, "SET_MODE") == 0 && ntok >= 6) {
        uint16_t sid = (uint16_t)strtoul(toks[1], NULL, 0);
        uint16_t inst = (uint16_t)strtoul(toks[2], NULL, 0);
        uint8_t major = (uint8_t)strtoul(toks[3], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[4], NULL, 0);
        handler_mode mode = MODE_ECHO;
        uint32_t arg = (ntok >= 7) ? (uint32_t)strtoul(toks[6], NULL, 0) : 0;
        if (parse_mode(toks[5], &mode) != 0) {
            emit("ERR -1 bad_mode");
            return;
        }
        pthread_mutex_lock(&g.lock);
        handler_cfg *h = find_or_add_handler(sid, inst, major, method, 1);
        if (!h) {
            pthread_mutex_unlock(&g.lock);
            emit("ERR -14 handler_table_full");
            return;
        }
        h->mode = mode;
        h->arg = arg;
        pthread_mutex_unlock(&g.lock);
        emit("SET_MODE_RESULT %u 0", (unsigned)method);
    } else if (strcmp(cmd, "REGISTER_RANGE") == 0 && ntok >= 7) {
        uint16_t sid = (uint16_t)strtoul(toks[1], NULL, 0);
        uint16_t inst = (uint16_t)strtoul(toks[2], NULL, 0);
        uint8_t major = (uint8_t)strtoul(toks[3], NULL, 0);
        uint16_t m_start = (uint16_t)strtoul(toks[4], NULL, 0);
        uint16_t m_end = (uint16_t)strtoul(toks[5], NULL, 0);
        handler_mode mode = MODE_ECHO;
        if (parse_mode(toks[6], &mode) != 0) {
            emit("ERR -1 bad_mode");
            return;
        }
        sx_service_id s = { sid, inst, major, 0 };
        unsigned ok = 0;
        int32_t first_err = 0;
        uint16_t fail_method = 0;
        for (uint32_t m = m_start; m <= m_end; ++m) {
            pthread_mutex_lock(&g.lock);
            handler_cfg *h = find_or_add_handler(sid, inst, major, (uint16_t)m, 1);
            if (h) {
                h->mode = mode;
                h->arg = 0;
            }
            pthread_mutex_unlock(&g.lock);
            int32_t rc = sx_app_register_request_handler(g.app, s, m, on_request, NULL);
            if (rc == SX_OK) {
                ok += 1;
            } else if (first_err == 0) {
                first_err = rc;
                fail_method = (uint16_t)m;
            }
        }
        emit("REGISTER_RANGE_RESULT ok=%u first_err=%d fail_method=%u", ok, (int)first_err, (unsigned)fail_method);
    } else if (strcmp(cmd, "UNREGISTER") == 0 && ntok >= 5) {
        sx_service_id s = {
            (uint16_t)strtoul(toks[1], NULL, 0),
            (uint16_t)strtoul(toks[2], NULL, 0),
            (uint8_t)strtoul(toks[3], NULL, 0),
            0
        };
        uint32_t method = (uint32_t)strtoul(toks[4], NULL, 0);
        emit("UNREGISTER_RESULT %u %d", (unsigned)method, (int)sx_app_unregister_request_handler(g.app, s, method));
    } else if (strcmp(cmd, "OFFER") == 0 && ntok >= 5) {
        sx_service_id s = {
            (uint16_t)strtoul(toks[1], NULL, 0),
            (uint16_t)strtoul(toks[2], NULL, 0),
            (uint8_t)strtoul(toks[3], NULL, 0),
            (uint32_t)strtoul(toks[4], NULL, 0)
        };
        emit("OFFER_RESULT %d", (int)sx_app_offer_service(g.app, s));
    } else if (strcmp(cmd, "STOP_OFFER") == 0 && ntok >= 5) {
        sx_service_id s = {
            (uint16_t)strtoul(toks[1], NULL, 0),
            (uint16_t)strtoul(toks[2], NULL, 0),
            (uint8_t)strtoul(toks[3], NULL, 0),
            (uint32_t)strtoul(toks[4], NULL, 0)
        };
        emit("STOP_OFFER_RESULT %d", (int)sx_app_stop_offer_service(g.app, s));
    } else if (strcmp(cmd, "RESOLVE") == 0 && ntok >= 6) {
        sx_service_match m;
        memset(&m, 0, sizeof(m));
        m.service_id = (uint16_t)strtoul(toks[1], NULL, 0);
        m.instance_id = (uint16_t)strtoul(toks[2], NULL, 0);
        m.major = (uint8_t)strtoul(toks[3], NULL, 0);
        m.instance_is_any = 0;
        m.minor_match = SX_MINOR_EXACT;
        m.minor = (uint32_t)strtoul(toks[4], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[5], NULL, 0);
        int slot = -1;
        pthread_mutex_lock(&g.lock);
        for (int i = 0; i < MAX_TOKENS; ++i) {
            if (!g.tokens[i]) {
                slot = i;
                break;
            }
        }
        pthread_mutex_unlock(&g.lock);
        if (slot < 0) {
            emit("RESOLVE_ERR -14");
            return;
        }
        sx_service_token *tok_ptr = NULL;
        int32_t rc = sx_app_resolve_service(g.app, m, timeout_ms, &tok_ptr);
        if (rc != SX_OK) {
            emit("RESOLVE_ERR %d", (int)rc);
            return;
        }
        pthread_mutex_lock(&g.lock);
        g.tokens[slot] = tok_ptr;
        pthread_mutex_unlock(&g.lock);
        emit("TOKEN %d %u", slot, (unsigned)m.minor);
    } else if (strcmp(cmd, "RELEASE") == 0 && ntok >= 2) {
        int slot = (int)strtol(toks[1], NULL, 0);
        sx_service_token *t = NULL;
        pthread_mutex_lock(&g.lock);
        if (slot >= 0 && slot < MAX_TOKENS) {
            t = g.tokens[slot];
            g.tokens[slot] = NULL;
        }
        pthread_mutex_unlock(&g.lock);
        if (!t) {
            emit("RELEASE_RESULT -1");
            return;
        }
        emit("RELEASE_RESULT %d", (int)sx_app_release_service(g.app, t));
    } else if (strcmp(cmd, "RELEASE_KEEP") == 0 && ntok >= 2) {
        int slot = (int)strtol(toks[1], NULL, 0);
        sx_service_token *t = NULL;
        pthread_mutex_lock(&g.lock);
        if (slot >= 0 && slot < MAX_TOKENS) {
            t = g.tokens[slot];
        }
        pthread_mutex_unlock(&g.lock);
        if (!t) {
            emit("RELEASE_RESULT -1");
            return;
        }
        int32_t rc = sx_app_release_service(g.app, t);
        if (rc == SX_OK) {
            pthread_mutex_lock(&g.lock);
            if (g.tokens[slot] == t) {
                g.tokens[slot] = NULL;
            }
            pthread_mutex_unlock(&g.lock);
        }
        emit("RELEASE_RESULT %d", (int)rc);
    } else if (strcmp(cmd, "RETAIN") == 0 && ntok >= 2) {
        int src = (int)strtol(toks[1], NULL, 0);
        sx_service_token *t = (src >= 0 && src < MAX_TOKENS) ? g.tokens[src] : NULL;
        if (!t) {
            emit("RETAIN_RESULT -1 -1");
            return;
        }
        int dst = -1;
        pthread_mutex_lock(&g.lock);
        for (int i = 0; i < MAX_TOKENS; ++i) {
            if (!g.tokens[i]) {
                dst = i;
                break;
            }
        }
        pthread_mutex_unlock(&g.lock);
        if (dst < 0) {
            emit("RETAIN_RESULT -1 -14");
            return;
        }
        sx_service_token *out_tok = NULL;
        int32_t rc = sx_app_retain_service_token(g.app, t, &out_tok);
        if (rc == SX_OK) {
            pthread_mutex_lock(&g.lock);
            g.tokens[dst] = out_tok;
            pthread_mutex_unlock(&g.lock);
            emit("RETAIN_RESULT %d 0", dst);
        } else {
            emit("RETAIN_RESULT -1 %d", (int)rc);
        }
    } else if (strcmp(cmd, "RELEASE_IN_CB") == 0 && ntok >= 2) {
        pthread_mutex_lock(&g.lock);
        g.release_in_cb_slot = (int)strtol(toks[1], NULL, 0);
        pthread_mutex_unlock(&g.lock);
        emit("RELEASE_IN_CB_SET %d", g.release_in_cb_slot);
    } else if (strcmp(cmd, "DRAIN") == 0 && ntok >= 3) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[2], NULL, 0);
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        if (!t) {
            emit("DRAIN_RESULT -1");
            return;
        }
        emit("DRAIN_RESULT %d", (int)sx_app_drain_service_callbacks(g.app, t, timeout_ms));
    } else if (strcmp(cmd, "REG_RESULT") == 0 && ntok >= 3) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        emit("REG_RESULT_STATUS %d", t ? (int)sx_app_register_method_result_handler(g.app, t, method, on_result, NULL) : -1);
    } else if (strcmp(cmd, "UNREG_RESULT") == 0 && ntok >= 3) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        emit("UNREG_RESULT_STATUS %d", t ? (int)sx_app_unregister_method_result_handler(g.app, t, method) : -1);
    } else if (strcmp(cmd, "CALL") == 0 && ntok >= 6) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[3], NULL, 0);
        uint64_t ctx = strtoull(toks[4], NULL, 0);
        int shared = (ntok >= 7 && strcmp(toks[6], "shared") == 0);
        uint8_t *buf = NULL;
        size_t len = 0;
        if (parse_payload(toks[5], &buf, &len) != 0) {
            emit("CALL_SUBMIT ctx=%" PRIu64 " req=0 status=-1", ctx);
            return;
        }
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        uint64_t req_id = 0;
        int32_t rc = t ? sx_app_call_with(g.app, t, method, buf, len, timeout_ms, ctx,
                                          shared ? NULL : on_result, NULL, &req_id)
                       : SX_INVALID_ARGUMENT;
        free(buf);
        pthread_mutex_lock(&g.lock);
        g.last_req_id = req_id;
        pthread_mutex_unlock(&g.lock);
        emit("CALL_SUBMIT ctx=%" PRIu64 " req=%" PRIu64 " status=%d", ctx, req_id, (int)rc);
    } else if (strcmp(cmd, "CALL_BATCH") == 0 && ntok >= 8) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[3], NULL, 0);
        uint64_t ctx_start = strtoull(toks[4], NULL, 0);
        uint64_t count = strtoull(toks[5], NULL, 0);
        size_t len = (size_t)strtoull(toks[6], NULL, 0);
        unsigned int byte_val = 0;
        int cancel_after = (ntok >= 9 && strcmp(toks[8], "cancel") == 0);
        sscanf(toks[7], "%x", &byte_val);
        uint8_t *buf = NULL;
        if (len > 0) {
            buf = (uint8_t *)malloc(len);
            if (!buf) {
                emit("BATCH_SUBMIT accepted=0 rejected=%" PRIu64 " first_err=-14", count);
                return;
            }
            memset(buf, (int)(byte_val & 0xFFU), len);
        }
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        uint64_t accepted = 0, rejected = 0, cancelled_ok = 0;
        int32_t first_err = 0;
        uint64_t first_req = 0;
        uint64_t err_counts[MAX_ERR_CODES];
        memset(err_counts, 0, sizeof(err_counts));
        for (uint64_t i = 0; i < count; ++i) {
            uint64_t req_id = 0;
            int32_t rc = t ? sx_app_call_with(g.app, t, method, buf, len, timeout_ms,
                                              ctx_start + i, on_result, NULL, &req_id)
                           : SX_INVALID_ARGUMENT;
            if (rc == SX_OK) {
                if (accepted == 0) {
                    first_req = req_id;
                }
                accepted += 1;
                if (cancel_after) {
                    if (sx_app_cancel_request(g.app, req_id) == SX_OK) {
                        cancelled_ok += 1;
                    }
                }
            } else {
                rejected += 1;
                err_counts[err_index(rc)] += 1;
                if (first_err == 0) {
                    first_err = rc;
                }
            }
        }
        free(buf);
        char codes[256];
        size_t pos = 0;
        codes[0] = '\0';
        for (int i = 1; i < MAX_ERR_CODES; ++i) {
            if (err_counts[i] > 0 && pos + 24 < sizeof(codes)) {
                int n = snprintf(codes + pos, sizeof(codes) - pos, "%s%d:%" PRIu64,
                                 pos ? "," : "", -i, err_counts[i]);
                if (n > 0) {
                    pos += (size_t)n;
                }
            }
        }
        emit("BATCH_SUBMIT accepted=%" PRIu64 " rejected=%" PRIu64
             " first_req=%" PRIu64 " first_err=%d cancel_ok=%" PRIu64 " codes=%s",
             accepted, rejected, first_req, (int)first_err, cancelled_ok,
             codes[0] ? codes : "none");
    } else if (strcmp(cmd, "CANCEL") == 0 && ntok >= 2) {
        uint64_t req_id = strtoull(toks[1], NULL, 0);
        emit("CANCEL_RESULT %" PRIu64 " %d", req_id, (int)sx_app_cancel_request(g.app, req_id));
    } else if (strcmp(cmd, "POST") == 0 && ntok >= 5) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[3], NULL, 0);
        uint8_t *buf = NULL;
        size_t len = 0;
        if (parse_payload(toks[4], &buf, &len) != 0) {
            emit("POST_SUBMIT -1 0");
            return;
        }
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        uint64_t req_id = 0;
        int32_t rc = t ? sx_app_post(g.app, t, method, buf, len, timeout_ms, on_completion, NULL, &req_id)
                       : SX_INVALID_ARGUMENT;
        free(buf);
        emit("POST_SUBMIT %d %" PRIu64, (int)rc, req_id);
    } else if (strcmp(cmd, "SUBSCRIBE") == 0 && ntok >= 3) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t event_id = (uint16_t)strtoul(toks[2], NULL, 0);
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        emit("SUBSCRIBE_RESULT %d", t ? (int)sx_app_subscribe(g.app, t, event_id, on_event, on_subscription, NULL) : -1);
    } else if (strcmp(cmd, "WATCH") == 0 && ntok >= 5) {
        sx_service_match m;
        memset(&m, 0, sizeof(m));
        m.service_id = (uint16_t)strtoul(toks[1], NULL, 0);
        m.instance_id = (uint16_t)strtoul(toks[2], NULL, 0);
        m.major = (uint8_t)strtoul(toks[3], NULL, 0);
        m.minor_match = SX_MINOR_EXACT;
        m.minor = (uint32_t)strtoul(toks[4], NULL, 0);
        int slot = -1;
        pthread_mutex_lock(&g.lock);
        for (int i = 0; i < MAX_WATCHES; ++i) {
            if (!g.watches[i]) {
                slot = i;
                break;
            }
        }
        pthread_mutex_unlock(&g.lock);
        sx_watch_id wid = 0;
        int32_t rc = (slot >= 0) ? sx_app_watch_service(g.app, m, on_availability, (void *)(intptr_t)slot, &wid) : SX_RESOURCE_EXHAUSTED;
        if (rc == SX_OK) {
            pthread_mutex_lock(&g.lock);
            g.watches[slot] = wid;
            pthread_mutex_unlock(&g.lock);
        }
        emit("WATCH_RESULT %d %d", slot, (int)rc);
    } else if (strcmp(cmd, "DEFER_COMPLETE") == 0 && ntok >= 5) {
        int slot = (int)strtol(toks[1], NULL, 0);
        sx_response_kind kind = (strcmp(toks[2], "err") == 0) ? SX_ERROR : SX_RESPONSE;
        sx_return_code rc_wire = (sx_return_code)strtoul(toks[3], NULL, 0);
        uint8_t *buf = NULL;
        size_t len = 0;
        int use_saved = (strcmp(toks[4], "saved") == 0);
        if (!use_saved && parse_payload(toks[4], &buf, &len) != 0) {
            emit("DEFER_RESULT %d -1", slot);
            return;
        }
        sx_deferred_response *dh = NULL;
        uint8_t *saved = NULL;
        size_t saved_len = 0;
        pthread_mutex_lock(&g.lock);
        if (slot >= 0 && slot < MAX_DEFERRED && g.deferred[slot].used) {
            dh = g.deferred[slot].handle;
            saved = g.deferred[slot].payload;
            saved_len = g.deferred[slot].len;
        }
        pthread_mutex_unlock(&g.lock);
        if (!dh) {
            free(buf);
            emit("DEFER_RESULT %d -1", slot);
            return;
        }
        const uint8_t *p = use_saved ? saved : buf;
        size_t plen = use_saved ? saved_len : len;
        int32_t rc = sx_deferred_response_complete(dh, kind, rc_wire, p, plen);
        free(buf);
        emit("DEFER_RESULT %d %d", slot, (int)rc);
    } else if (strcmp(cmd, "DEFER_RELEASE") == 0 && ntok >= 2) {
        int slot = (int)strtol(toks[1], NULL, 0);
        sx_deferred_response *dh = NULL;
        uint8_t *saved = NULL;
        pthread_mutex_lock(&g.lock);
        if (slot >= 0 && slot < MAX_DEFERRED && g.deferred[slot].used) {
            dh = g.deferred[slot].handle;
            saved = g.deferred[slot].payload;
            g.deferred[slot].used = 0;
            g.deferred[slot].handle = NULL;
            g.deferred[slot].payload = NULL;
            g.deferred[slot].len = 0;
            if (g.deferred_active > 0) {
                g.deferred_active -= 1;
            }
        }
        pthread_mutex_unlock(&g.lock);
        if (!dh) {
            emit("DEFER_RELEASE_RESULT %d -1", slot);
            return;
        }
        free(saved);
        emit("DEFER_RELEASE_RESULT %d %d", slot, (int)sx_deferred_response_release(dh));
    } else if (strcmp(cmd, "DEFER_WAIT") == 0 && ntok >= 3) {
        uint64_t target = strtoull(toks[1], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[2], NULL, 0);
        struct timespec ts;
        record_deadline(&ts, timeout_ms);
        pthread_mutex_lock(&g.lock);
        int timed_out = 0;
        while (g.deferred_total < target) {
            if (pthread_cond_timedwait(&g.defer_cond, &g.lock, &ts) == ETIMEDOUT) {
                timed_out = (g.deferred_total < target);
                break;
            }
        }
        emit("%s total=%" PRIu64 " active=%" PRIu64,
             timed_out ? "DEFER_WAIT_TIMEOUT" : "DEFER_WAIT_DONE",
             g.deferred_total, g.deferred_active);
        pthread_mutex_unlock(&g.lock);
    } else if (strcmp(cmd, "DEFER_COMPLETE_ALL") == 0 && ntok >= 3) {
        sx_response_kind kind = (strcmp(toks[1], "err") == 0) ? SX_ERROR : SX_RESPONSE;
        sx_return_code rc_wire = (sx_return_code)strtoul(toks[2], NULL, 0);
        uint64_t ok = 0, errs = 0;
        int32_t first_err = 0;
        for (int i = 0; i < MAX_DEFERRED; ++i) {
            sx_deferred_response *dh = NULL;
            uint8_t *saved = NULL;
            size_t saved_len = 0;
            pthread_mutex_lock(&g.lock);
            if (g.deferred[i].used) {
                dh = g.deferred[i].handle;
                saved = g.deferred[i].payload;
                saved_len = g.deferred[i].len;
                g.deferred[i].used = 0;
                g.deferred[i].handle = NULL;
                g.deferred[i].payload = NULL;
                g.deferred[i].len = 0;
                if (g.deferred_active > 0) {
                    g.deferred_active -= 1;
                }
            }
            pthread_mutex_unlock(&g.lock);
            if (!dh) {
                continue;
            }
            int32_t rc = sx_deferred_response_complete(dh, kind, rc_wire, saved, saved_len);
            if (rc == SX_OK) {
                ok += 1;
            } else {
                errs += 1;
                if (first_err == 0) {
                    first_err = rc;
                }
            }
            (void)sx_deferred_response_release(dh);
            free(saved);
        }
        emit("DEFER_ALL_DONE ok=%" PRIu64 " errs=%" PRIu64 " first_err=%d", ok, errs, (int)first_err);
    } else if (strcmp(cmd, "DEFER_RELEASE_ALL") == 0) {
        uint64_t released = 0;
        for (int i = 0; i < MAX_DEFERRED; ++i) {
            sx_deferred_response *dh = NULL;
            uint8_t *saved = NULL;
            pthread_mutex_lock(&g.lock);
            if (g.deferred[i].used) {
                dh = g.deferred[i].handle;
                saved = g.deferred[i].payload;
                g.deferred[i].used = 0;
                g.deferred[i].handle = NULL;
                g.deferred[i].payload = NULL;
                g.deferred[i].len = 0;
                if (g.deferred_active > 0) {
                    g.deferred_active -= 1;
                }
            }
            pthread_mutex_unlock(&g.lock);
            if (!dh) {
                continue;
            }
            (void)sx_deferred_response_release(dh);
            free(saved);
            released += 1;
        }
        emit("DEFER_RELEASE_ALL_DONE count=%" PRIu64, released);
    } else if (strcmp(cmd, "DEFER_COUNT") == 0) {
        pthread_mutex_lock(&g.lock);
        emit("DEFER_COUNT total=%" PRIu64 " active=%" PRIu64 " req=%" PRIu64,
             g.deferred_total, g.deferred_active, g.request_total);
        pthread_mutex_unlock(&g.lock);
    } else if (strcmp(cmd, "GATE_OPEN") == 0 && ntok >= 2) {
        int id = (int)strtol(toks[1], NULL, 0);
        if (id >= 0 && id < MAX_GATES) {
            pthread_mutex_lock(&g.lock);
            g.gates[id].open = 1;
            pthread_cond_broadcast(&g.gates[id].cond);
            pthread_mutex_unlock(&g.lock);
        }
        emit("GATE_OPENED %d", id);
    } else if (strcmp(cmd, "GATE_RESET") == 0 && ntok >= 2) {
        int id = (int)strtol(toks[1], NULL, 0);
        if (id >= 0 && id < MAX_GATES) {
            pthread_mutex_lock(&g.lock);
            g.gates[id].open = 0;
            g.gates[id].waiters = 0;
            pthread_mutex_unlock(&g.lock);
        }
        emit("GATE_RESET_DONE %d", id);
    } else if (strcmp(cmd, "RESULT_GATE") == 0 && ntok >= 2) {
        pthread_mutex_lock(&g.lock);
        g.result_gate = (int)strtol(toks[1], NULL, 0);
        pthread_mutex_unlock(&g.lock);
        emit("RESULT_GATE_SET %d", g.result_gate);
    } else if (strcmp(cmd, "VERBOSE") == 0 && ntok >= 3) {
        pthread_mutex_lock(&g.lock);
        g.result_verbose = (int)strtol(toks[1], NULL, 0);
        g.defer_verbose = (int)strtol(toks[2], NULL, 0);
        pthread_mutex_unlock(&g.lock);
        emit("VERBOSE_SET %d %d", g.result_verbose, g.defer_verbose);
    } else if (strcmp(cmd, "RESULT_RESET") == 0) {
        pthread_mutex_lock(&g.lock);
        g.result_total = 0;
        g.result_ok = 0;
        g.result_nonzero_resp = 0;
        g.result_err_resp = 0;
        g.result_sent = 0;
        g.result_failed = 0;
        g.result_dup = 0;
        memset(g.err_counts, 0, sizeof(g.err_counts));
        memset(g.ctx_seen, 0, MAX_CTX_TRACK);
        pthread_mutex_unlock(&g.lock);
        emit("RESULT_RESET_DONE");
    } else if (strcmp(cmd, "RESULT_STATS") == 0) {
        print_result_stats("RESULT_STATS");
    } else if (strcmp(cmd, "RESULT_WAIT") == 0 && ntok >= 3) {
        uint64_t target = strtoull(toks[1], NULL, 0);
        uint64_t timeout_ms = strtoull(toks[2], NULL, 0);
        struct timespec ts;
        record_deadline(&ts, timeout_ms);
        pthread_mutex_lock(&g.lock);
        int timed_out = 0;
        while (g.result_total < target) {
            if (pthread_cond_timedwait(&g.result_cond, &g.lock, &ts) == ETIMEDOUT) {
                timed_out = (g.result_total < target);
                break;
            }
        }
        pthread_mutex_unlock(&g.lock);
        print_result_stats(timed_out ? "RESULT_WAIT_TIMEOUT" : "RESULT_WAIT_DONE");
    } else if (strcmp(cmd, "IS_CONNECTED") == 0) {
        int32_t val = 0;
        int32_t rc = sx_app_is_connected(g.app, &val);
        emit("CONNECTED_STATE %d %d", (int)rc, (int)val);
    } else if (strcmp(cmd, "CONTROL_STATE") == 0) {
        int32_t val = -1;
        int32_t rc = sx_app_control_state(g.app, &val);
        emit("CTRL_STATE %d %d", (int)rc, (int)val);
    } else if (strcmp(cmd, "METHOD_PATH") == 0 && ntok >= 3) {
        int slot = (int)strtol(toks[1], NULL, 0);
        uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
        sx_service_token *t = (slot >= 0 && slot < MAX_TOKENS) ? g.tokens[slot] : NULL;
        sx_method_path_status st;
        memset(&st, 0, sizeof(st));
        int32_t rc = t ? sx_app_method_path(g.app, t, method, &st) : SX_INVALID_ARGUMENT;
        emit("METHOD_PATH_RESULT rc=%d route=%d reason=%d", (int)rc, (int)st.route, (int)st.reason);
    } else if (strcmp(cmd, "DEINIT") == 0) {
        int32_t rc = sx_app_deinit(g.app);
        g.app = NULL;
        emit("DEINIT_RESULT %d", (int)rc);
        if (rc == SX_OK) {
            exit(0);
        }
    } else if (strcmp(cmd, "QUIT") == 0) {
        emit("QUITTING");
        exit(0);
    } else {
        emit("ERR -1 unknown_cmd");
    }
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <socket> <name> <config_path>\n", argv[0]);
        return 2;
    }
    memset(&g, 0, sizeof(g));
    pthread_mutex_init(&g.out_lock, NULL);
    pthread_mutex_init(&g.lock, NULL);
    pthread_cond_init(&g.result_cond, NULL);
    pthread_cond_init(&g.defer_cond, NULL);
    for (int i = 0; i < MAX_GATES; ++i) {
        pthread_cond_init(&g.gates[i].cond, NULL);
    }
    g.result_verbose = 1;
    g.defer_verbose = 1;
    g.watch_verbose = 1;
    g.result_gate = -1;
    g.release_in_cb_slot = -1;
    g.handlers = (handler_cfg *)calloc(MAX_HANDLERS, sizeof(handler_cfg));
    g.deferred = (deferred_slot *)calloc(MAX_DEFERRED, sizeof(deferred_slot));
    g.ctx_seen = (uint8_t *)calloc(MAX_CTX_TRACK, 1);
    if (!g.handlers || !g.deferred || !g.ctx_seen) {
        emit("CONNECT_ERR -14");
        return 1;
    }

    size_t cfg_len = 0;
    char *cfg = read_file_all(argv[3], &cfg_len);
    if (!cfg) {
        emit("CONNECT_ERR -5");
        return 1;
    }
    int32_t rc = sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]),
                                (const uint8_t *)argv[2], strlen(argv[2]),
                                (const uint8_t *)cfg, cfg_len, &g.app);
    free(cfg);
    if (rc != SX_OK) {
        emit("CONNECT_ERR %d", (int)rc);
        return 1;
    }
    (void)sx_app_set_data_loss_handler(g.app, on_data_loss, NULL);
    emit("CONNECTED %d", (int)getpid());

    char line[4096];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        handle_command(line);
    }
    if (g.app) {
        (void)sx_app_deinit(g.app);
    }
    return 0;
}
