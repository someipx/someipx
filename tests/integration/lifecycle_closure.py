#!/usr/bin/env python3
"""Cross-process lifecycle and direct-path closure tests (PR-056, PR-010, PR-011, PR-012).

Exercises separate `someipxd` and C99 (`libsomeipx_sdk_c`) OS processes covering:
- PR-056: `sx_app_event_path` direct vs centralized subscribed-event route reporting
  and domain/control transition isolation under saturated single-worker callback pools;
- PR-010: Daemon abrupt crash (`SIGKILL`) and restart Method exclusive ownership race
  across multiple provider processes, pre-restart token invalidation, and late reply isolation;
- PR-011: Simultaneous local `socketpair` direct + real remote UDP and TCP SOME/IP-SD
  subscribed event fan-out (including AUTOSAR E2E Profile P04 and multi-segment SOME/IP-TP)
  with cross-process concurrent revocation and resource return-to-zero verification;
- PR-012: Dual-side recovery orderings (provider-first, consumer-first, daemon-only restart,
  fresh lifecycle after application exit) and runtime configuration conflict rejection.
"""
import json
import os
from pathlib import Path
import platform
import queue
import signal
import socket
import subprocess
import tempfile
import threading
import time

from network_smoke import ROOT

SX_OK = 0
SX_INVALID_CONFIG = -5
SX_CONFLICT = -6
SX_STALE_HANDLE = -8
SX_TIMEOUT = -11
SX_CANCELLED = -12
SX_DISCONNECTED = -13

SX_CONTROL_OFFLINE = 0
SX_CONTROL_ONLINE = 2

SX_ROUTE_CENTRALIZED = 0
SX_ROUTE_DIRECT_ONLINE = 1
SX_ROUTE_UNAVAILABLE = 3

SX_UNAVAILABLE_NONE = 0
SX_UNAVAILABLE_TOKEN_RELEASED = 3
SX_UNAVAILABLE_INVALID_EVENT = 7
SX_UNAVAILABLE_NOT_SUBSCRIBED = 8

SX_E2E_UNPROTECTED = 0
SX_E2E_OK = 1
SX_SM_VALID = 3

C_DRIVER_SOURCE = r'''
#define _POSIX_C_SOURCE 200809L
#include "someipx.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_SLOTS 32
#define MAX_HANDLERS 32
#define MAX_DEFERRED 32

typedef struct {
    int used;
    uint16_t svc_id;
    uint16_t method;
    int defer_flag;
    char tag[32];
} handler_slot;

typedef struct {
    int used;
    int block_sub;
    int block_ev;
    uint16_t event_id;
} sub_slot;

static pthread_mutex_t out_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cv = PTHREAD_COND_INITIALIZER;
static int gates_open = 0;

static pthread_mutex_t pub_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pub_cv = PTHREAD_COND_INITIALIZER;

static sx_app *g_app = NULL;
static sx_service_token *g_tokens[MAX_SLOTS];
static handler_slot g_handlers[MAX_HANDLERS];
static sx_deferred_response *g_deferred[MAX_DEFERRED];
static sub_slot g_subs[MAX_SLOTS];

static void emit(const char *fmt, ...) {
    va_list ap;
    pthread_mutex_lock(&out_mu);
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
    pthread_mutex_unlock(&out_mu);
}

static void wait_gate(const char *which) {
    pthread_mutex_lock(&gate_mu);
    if (!gates_open) {
        emit("%s", which);
        while (!gates_open) {
            pthread_cond_wait(&gate_cv, &gate_mu);
        }
    }
    pthread_mutex_unlock(&gate_mu);
}

static void on_request(void *user, const sx_app_request *req, sx_response *resp) {
    handler_slot *h = (handler_slot *)user;
    if (req->len >= 6 && memcmp(req->data, "BLOCK:", 6) == 0) {
        wait_gate("BIZ_BLOCKED");
    }
    if (h->defer_flag && req->len >= 5 && memcmp(req->data, "HOLD:", 5) == 0) {
        sx_deferred_response *def = NULL;
        int32_t rc = sx_response_defer(resp, &def);
        if (rc != SX_OK) {
            emit("DEFER_ERR %" PRId32, rc);
            return;
        }
        int slot = -1;
        pthread_mutex_lock(&gate_mu);
        for (int i = 0; i < MAX_DEFERRED; ++i) {
            if (!g_deferred[i]) {
                g_deferred[i] = def;
                slot = i;
                break;
            }
        }
        pthread_mutex_unlock(&gate_mu);
        if (slot < 0) {
            sx_deferred_response_release(def);
            emit("DEFER_FULL");
            return;
        }
        emit("DEFERRED %d %" PRIu16 " %" PRIu16, slot, req->service.service_id, req->method);
        return;
    }
    size_t tag_len = strlen(h->tag);
    size_t total = tag_len + 1 + req->len;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf) {
        return;
    }
    memcpy(buf, h->tag, tag_len);
    buf[tag_len] = ':';
    if (req->len > 0) {
        memcpy(buf + tag_len + 1, req->data, req->len);
    }
    (void)sx_response_set(resp, SX_RESPONSE, SX_RETURN_OK, buf, total);
    free(buf);
}

static void on_field_set(void *user, const sx_app_request *req, sx_response *resp) {
    (void)user;
    (void)sx_response_set(resp, SX_RESPONSE, SX_RETURN_OK, req->data, req->len);
}

static void on_call_result(void *user, const sx_app_result *res) {
    (void)user;
    char body[128];
    size_t n = res->len < sizeof(body) - 1 ? res->len : sizeof(body) - 1;
    if (n > 0 && res->data) {
        memcpy(body, res->data, n);
    }
    body[n] = '\0';
    for (size_t i = 0; i < n; ++i) {
        if (body[i] < 32 || body[i] > 126 || body[i] == ' ') {
            body[i] = '_';
        }
    }
    emit("CALL_DONE ctx=%" PRIu64 " kind=%u rc=%u err=%" PRId32 " body=%s",
         res->context, (unsigned)res->kind, (unsigned)res->return_code, (int32_t)res->error, body);
}

static void on_watch(void *user, const sx_service_availability *avail) {
    int slot = (int)(intptr_t)user;
    if (avail->kind == SX_SERVICE_AVAILABLE && slot >= 0 && slot < MAX_SLOTS) {
        sx_service_token *ret = NULL;
        if (sx_app_retain_service_token(g_app, avail->token, &ret) == SX_OK) {
            if (g_tokens[slot]) {
                (void)sx_app_release_service(g_app, g_tokens[slot]);
            }
            g_tokens[slot] = ret;
        }
    }
    emit("WATCH_EVENT svc=%" PRIu16 " kind=%u err=%" PRId32,
         avail->service.service_id, (unsigned)avail->kind, (int32_t)avail->error);
}

static void on_event(void *user, const sx_event_notification *ev) {
    sub_slot *s = (sub_slot *)user;
    if (s->block_ev && ev->len >= 6 && memcmp(ev->data, "BLOCK:", 6) == 0) {
        wait_gate("BIZ_BLOCKED");
    }
    char head[48];
    size_t n = ev->len < 32 ? ev->len : 32;
    if (n > 0 && ev->data) {
        memcpy(head, ev->data, n);
    }
    head[n] = '\0';
    for (size_t i = 0; i < n; ++i) {
        if (head[i] < 32 || head[i] > 126 || head[i] == ' ') {
            head[i] = '_';
        }
    }
    uint32_t csum = 2166136261u;
    for (size_t i = 0; i < ev->len; ++i) {
        csum ^= ev->data[i];
        csum *= 16777619u;
    }
    emit("EV_NOTE event=%" PRIu16 " len=%zu prof=%u sm=%u csum=%08x head=%s",
         ev->event, ev->len, (unsigned)ev->e2e.profile, (unsigned)ev->e2e.state, csum, head);
}

static void on_sub_status(void *user, const sx_subscription_status *st) {
    sub_slot *s = (sub_slot *)user;
    if (s->block_sub) {
        wait_gate("SUB_BLOCKED");
    }
    emit("SUB_STATUS event=%" PRIu16 " kind=%u state=%u err=%" PRId32,
         s->event_id, (unsigned)st->kind, (unsigned)st->state, (int32_t)st->error);
}

typedef struct {
    int done;
    sx_result rc;
} pub_wait_t;

static void on_pub_complete(void *user, sx_result rc) {
    pub_wait_t *w = (pub_wait_t *)user;
    pthread_mutex_lock(&pub_mu);
    w->rc = rc;
    w->done = 1;
    pthread_cond_broadcast(&pub_cv);
    pthread_mutex_unlock(&pub_mu);
}

static char *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if ((size_t)sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <socket> <name> <config>\n", argv[0]);
        return 2;
    }
    size_t cfg_len = 0;
    char *cfg = read_file(argv[3], &cfg_len);
    if (!cfg) {
        fprintf(stderr, "failed to read config %s\n", argv[3]);
        return 2;
    }
    int32_t conn_rc = sx_app_connect(
        (const uint8_t *)argv[1], strlen(argv[1]),
        (const uint8_t *)argv[2], strlen(argv[2]),
        (const uint8_t *)cfg, cfg_len, &g_app);
    free(cfg);
    if (conn_rc != SX_OK) {
        emit("CONNECT_ERR %" PRId32, conn_rc);
        return 0;
    }
    emit("CONNECTED %d", (int)getpid());

    char line[1024];
    while (fgets(line, sizeof(line), stdin)) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        char *toks[12];
        int n = 0;
        char *save = NULL;
        for (char *p = strtok_r(line, " ", &save); p && n < 12; p = strtok_r(NULL, " ", &save)) {
            toks[n++] = p;
        }
        if (n == 0) {
            continue;
        }
        const char *cmd = toks[0];
        if (strcmp(cmd, "CONTROL_STATE") == 0) {
            int32_t st = -1;
            int32_t rc = sx_app_control_state(g_app, &st);
            emit("CTRL rc=%" PRId32 " state=%" PRId32, rc, st);
        } else if (strcmp(cmd, "REG_RR") == 0 && n >= 5) {
            uint16_t svc_id = (uint16_t)strtoul(toks[1], NULL, 0);
            uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
            const char *tag = toks[3];
            int defer_flag = (int)strtol(toks[4], NULL, 0);
            int idx = -1;
            for (int i = 0; i < MAX_HANDLERS; ++i) {
                if (!g_handlers[i].used) {
                    idx = i;
                    break;
                }
            }
            if (idx < 0) {
                emit("REG_RR_RC -14");
                continue;
            }
            g_handlers[idx].used = 1;
            g_handlers[idx].svc_id = svc_id;
            g_handlers[idx].method = method;
            g_handlers[idx].defer_flag = defer_flag;
            snprintf(g_handlers[idx].tag, sizeof(g_handlers[idx].tag), "%s", tag);
            sx_service_id svc = {svc_id, 1, 1, 0};
            int32_t rc = sx_app_register_request_handler(g_app, svc, method, on_request, &g_handlers[idx]);
            if (rc != SX_OK) {
                g_handlers[idx].used = 0;
            }
            emit("REG_RR_RC %" PRId32, rc);
        } else if (strcmp(cmd, "UNREG") == 0 && n >= 3) {
            uint16_t svc_id = (uint16_t)strtoul(toks[1], NULL, 0);
            uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
            sx_service_id svc = {svc_id, 1, 1, 0};
            int32_t rc = sx_app_unregister_request_handler(g_app, svc, method);
            emit("UNREG_RC %" PRId32, rc);
        } else if (strcmp(cmd, "COMPLETE_DEFER") == 0 && n >= 3) {
            int slot = (int)strtol(toks[1], NULL, 0);
            const char *body = toks[2];
            sx_deferred_response *def = NULL;
            pthread_mutex_lock(&gate_mu);
            if (slot >= 0 && slot < MAX_DEFERRED) {
                def = g_deferred[slot];
                g_deferred[slot] = NULL;
            }
            pthread_mutex_unlock(&gate_mu);
            if (!def) {
                emit("DEFER_COMPLETE_RC -1");
                continue;
            }
            int32_t rc = sx_deferred_response_complete(
                def, SX_RESPONSE, SX_RETURN_OK, (const uint8_t *)body, strlen(body));
            (void)sx_deferred_response_release(def);
            emit("DEFER_COMPLETE_RC %" PRId32, rc);
        } else if (strcmp(cmd, "REG_FIELD") == 0 && n >= 6) {
            uint16_t svc_id = (uint16_t)strtoul(toks[1], NULL, 0);
            uint16_t getter = (uint16_t)strtoul(toks[2], NULL, 0);
            uint16_t setter = (uint16_t)strtoul(toks[3], NULL, 0);
            uint16_t notifier = (uint16_t)strtoul(toks[4], NULL, 0);
            const char *init_val = toks[5];
            sx_service_id svc = {svc_id, 1, 1, 0};
            sx_field_accessors acc = {1, 1, 1, getter, setter, notifier};
            int32_t rc = sx_app_register_field(
                g_app, svc, acc, 1, (const uint8_t *)init_val, strlen(init_val), on_field_set, NULL);
            emit("REG_FIELD_RC %" PRId32, rc);
        } else if (strcmp(cmd, "OFFER") == 0 && n >= 2) {
            uint16_t svc_id = (uint16_t)strtoul(toks[1], NULL, 0);
            sx_service_id svc = {svc_id, 1, 1, 0};
            int32_t rc = sx_app_offer_service(g_app, svc);
            emit("OFFER_RC %" PRId32, rc);
        } else if (strcmp(cmd, "STOP_OFFER") == 0 && n >= 2) {
            uint16_t svc_id = (uint16_t)strtoul(toks[1], NULL, 0);
            sx_service_id svc = {svc_id, 1, 1, 0};
            int32_t rc = sx_app_stop_offer_service(g_app, svc);
            emit("STOP_OFFER_RC %" PRId32, rc);
        } else if (strcmp(cmd, "WATCH") == 0 && n >= 3) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t svc_id = (uint16_t)strtoul(toks[2], NULL, 0);
            sx_service_match m;
            memset(&m, 0, sizeof(m));
            m.service_id = svc_id;
            m.instance_id = 1;
            m.major = 1;
            m.instance_is_any = SX_INSTANCE_EXACT;
            m.minor_match = SX_MINOR_EXACT;
            m.minor = 0;
            sx_watch_id wid = 0;
            int32_t rc = sx_app_watch_service(g_app, m, on_watch, (void *)(intptr_t)slot, &wid);
            emit("WATCH_RC %" PRId32 " %" PRIu64, rc, wid);
        } else if (strcmp(cmd, "STOP_WATCH") == 0 && n >= 2) {
            sx_watch_id wid = (sx_watch_id)strtoull(toks[1], NULL, 0);
            int32_t rc = sx_app_stop_watch_service(g_app, wid);
            emit("STOP_WATCH_RC %" PRId32, rc);
        } else if (strcmp(cmd, "RESOLVE") == 0 && n >= 4) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t svc_id = (uint16_t)strtoul(toks[2], NULL, 0);
            uint64_t timeout_ms = (uint64_t)strtoull(toks[3], NULL, 0);
            sx_service_match m;
            memset(&m, 0, sizeof(m));
            m.service_id = svc_id;
            m.instance_id = 1;
            m.major = 1;
            m.instance_is_any = SX_INSTANCE_EXACT;
            m.minor_match = SX_MINOR_EXACT;
            m.minor = 0;
            if (g_tokens[slot]) {
                (void)sx_app_release_service(g_app, g_tokens[slot]);
                g_tokens[slot] = NULL;
            }
            int32_t rc = sx_app_resolve_service(g_app, m, timeout_ms, &g_tokens[slot]);
            emit("RESOLVE_RC %" PRId32, rc);
        } else if (strcmp(cmd, "RELEASE_TOK") == 0 && n >= 2) {
            int slot = (int)strtol(toks[1], NULL, 0);
            int32_t rc = SX_INVALID_ARGUMENT;
            if (slot >= 0 && slot < MAX_SLOTS && g_tokens[slot]) {
                rc = sx_app_release_service(g_app, g_tokens[slot]);
                g_tokens[slot] = NULL;
            }
            emit("RELEASE_TOK_RC %" PRId32, rc);
        } else if (strcmp(cmd, "CALL") == 0 && n >= 6) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
            uint64_t ctx = (uint64_t)strtoull(toks[3], NULL, 0);
            const char *body = strcmp(toks[4], "-") == 0 ? "" : toks[4];
            uint64_t timeout_ms = (uint64_t)strtoull(toks[5], NULL, 0);
            uint64_t req_id = 0;
            int32_t rc = sx_app_call_with(
                g_app, g_tokens[slot], method,
                (const uint8_t *)body, strlen(body),
                timeout_ms, ctx, on_call_result, NULL, &req_id);
            emit("CALL_SUBMIT_RC %" PRId32, rc);
        } else if (strcmp(cmd, "SUB") == 0 && n >= 5) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t ev_id = (uint16_t)strtoul(toks[2], NULL, 0);
            int b_sub = (int)strtol(toks[3], NULL, 0);
            int b_ev = (int)strtol(toks[4], NULL, 0);
            int sidx = -1;
            for (int i = 0; i < MAX_SLOTS; ++i) {
                if (!g_subs[i].used) {
                    sidx = i;
                    break;
                }
            }
            g_subs[sidx].used = 1;
            g_subs[sidx].block_sub = b_sub;
            g_subs[sidx].block_ev = b_ev;
            g_subs[sidx].event_id = ev_id;
            int32_t rc = sx_app_subscribe(g_app, g_tokens[slot], ev_id, on_event, on_sub_status, &g_subs[sidx]);
            emit("SUB_RC %" PRId32, rc);
        } else if (strcmp(cmd, "WAIT_SUB") == 0 && n >= 4) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t ev_id = (uint16_t)strtoul(toks[2], NULL, 0);
            uint64_t timeout_ms = (uint64_t)strtoull(toks[3], NULL, 0);
            int32_t rc = sx_app_subscribe_wait_active(g_app, g_tokens[slot], ev_id, timeout_ms);
            emit("WAIT_SUB_RC %" PRId32, rc);
        } else if (strcmp(cmd, "UNSUB") == 0 && n >= 3) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t ev_id = (uint16_t)strtoul(toks[2], NULL, 0);
            int32_t rc = sx_app_unsubscribe(g_app, g_tokens[slot], ev_id);
            emit("UNSUB_RC %" PRId32, rc);
        } else if (strcmp(cmd, "PUB") == 0 && n >= 4) {
            uint16_t svc_id = (uint16_t)strtoul(toks[1], NULL, 0);
            uint16_t ev_id = (uint16_t)strtoul(toks[2], NULL, 0);
            const char *spec = toks[3];
            uint8_t *buf = NULL;
            size_t len = 0;
            if (strncmp(spec, "fill:", 5) == 0) {
                unsigned long flen = 0;
                unsigned int byte_v = 0;
                if (sscanf(spec + 5, "%lu:%x", &flen, &byte_v) == 2 && flen > 0) {
                    buf = (uint8_t *)malloc(flen);
                    memset(buf, (int)(byte_v & 0xFFu), flen);
                    len = (size_t)flen;
                }
            } else {
                len = strlen(spec);
                buf = (uint8_t *)malloc(len ? len : 1);
                memcpy(buf, spec, len);
            }
            sx_service_id svc = {svc_id, 1, 1, 0};
            pub_wait_t wait_st = {0, SX_INTERNAL};
            int32_t rc = sx_app_publish_event(g_app, svc, ev_id, buf, len, on_pub_complete, &wait_st);
            free(buf);
            if (rc != SX_OK) {
                emit("PUB_DONE %" PRId32, rc);
            } else {
                pthread_mutex_lock(&pub_mu);
                while (!wait_st.done) {
                    pthread_cond_wait(&pub_cv, &pub_mu);
                }
                int32_t done_rc = (int32_t)wait_st.rc;
                pthread_mutex_unlock(&pub_mu);
                emit("PUB_DONE %" PRId32, done_rc);
            }
        } else if (strcmp(cmd, "METHOD_PATH") == 0 && n >= 3) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t method = (uint16_t)strtoul(toks[2], NULL, 0);
            sx_method_path_status st = {0, 0};
            int32_t rc = sx_app_method_path(g_app, g_tokens[slot], method, &st);
            emit("MPATH rc=%" PRId32 " route=%u reason=%u", rc, (unsigned)st.route, (unsigned)st.reason);
        } else if (strcmp(cmd, "EVENT_PATH") == 0 && n >= 3) {
            int slot = (int)strtol(toks[1], NULL, 0);
            uint16_t ev_id = (uint16_t)strtoul(toks[2], NULL, 0);
            sx_event_path_status st = {0, 0};
            int32_t rc = sx_app_event_path(g_app, g_tokens[slot], ev_id, &st);
            emit("EPATH rc=%" PRId32 " route=%u reason=%u", rc, (unsigned)st.route, (unsigned)st.reason);
        } else if (strcmp(cmd, "OPEN_GATES") == 0) {
            pthread_mutex_lock(&gate_mu);
            gates_open = 1;
            pthread_cond_broadcast(&gate_cv);
            pthread_mutex_unlock(&gate_mu);
            emit("GATES_OPENED");
        } else if (strcmp(cmd, "DEINIT") == 0) {
            for (int i = 0; i < MAX_SLOTS; ++i) {
                if (g_tokens[i]) {
                    (void)sx_app_release_service(g_app, g_tokens[i]);
                    g_tokens[i] = NULL;
                }
            }
            int32_t rc = sx_app_deinit(g_app);
            emit("DEINIT_RC %" PRId32, rc);
            if (rc == SX_OK) {
                return 0;
            }
        }
    }
    return 0;
}
'''


def iface_name():
    return 'lo0' if platform.system() == 'Darwin' else 'lo'


def reserve_port(sock_type):
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def fnv1a_32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def compile_driver(work_dir: Path, bin_dir: Path) -> Path:
    src = work_dir / 'lifecycle_closure_app.c'
    out = work_dir / 'lifecycle_closure_app'
    src.write_text(C_DRIVER_SOURCE)
    cc = os.getenv('CC', 'cc')
    subprocess.run([
        cc, '-std=c99', '-pedantic', '-Wall', '-Wextra', '-Werror', '-pthread',
        '-I', str(ROOT / 'crates/sdk-c/include'),
        str(src),
        '-L', str(bin_dir), f'-Wl,-rpath,{bin_dir}', '-lsomeipx_sdk_c',
        '-o', str(out),
    ], check=True)
    return out


class DaemonRunner:
    def __init__(self, bin_dir: Path, sock: Path, log_dir: Path):
        self.bin_dir = bin_dir
        self.sock = sock
        self.log_dir = log_dir
        self.proc = None
        self._log_file = None

    def start(self, unlink_stale=False):
        if unlink_stale and self.sock.exists():
            self.sock.unlink()
        log_path = self.log_dir / f'daemon-{time.monotonic_ns()}.log'
        self._log_file = log_path.open('w+')
        self.proc = subprocess.Popen(
            [str(self.bin_dir / 'someipxd'), '--socket', str(self.sock), '--allow-unconfigured'],
            stdin=subprocess.DEVNULL, stdout=self._log_file, stderr=self._log_file,
        )
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._log_file.seek(0)
                raise RuntimeError(f'someipxd exited early: {self._log_file.read()}')
            if self.sock.exists():
                try:
                    self.status()
                    return self
                except Exception:
                    pass
            time.sleep(0.02)
        raise TimeoutError('someipxd startup timed out')

    def status(self):
        out = subprocess.check_output(
            [str(self.bin_dir / 'someipxctl'), '--socket', str(self.sock), 'status'],
            timeout=5,
        )
        return json.loads(out)['Ok']['Snapshot']['value']

    def ctl(self, *args):
        return subprocess.run(
            [str(self.bin_dir / 'someipxctl'), '--socket', str(self.sock), *args],
            check=True, capture_output=True, text=True, timeout=5,
        )

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)
        if self._log_file and not self._log_file.closed:
            self._log_file.close()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            rc = self.proc.wait(timeout=8)
            assert rc == 0, f'someipxd exited with {rc}'
        if self._log_file and not self._log_file.closed:
            self._log_file.close()


class CAppRunner:
    def __init__(self, binary: Path, sock: Path, name: str, cfg_path: Path, log_dir: Path, expect_connect=True):
        self.name = name
        self._stderr_path = log_dir / f'app-{name}-{time.monotonic_ns()}.log'
        self._stderr = self._stderr_path.open('w+')
        self.proc = subprocess.Popen(
            [str(binary), str(sock), name, str(cfg_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr,
            text=True, bufsize=1,
        )
        self.q = queue.Queue()
        self.pending = []
        self.history = []
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()
        if expect_connect:
            self.wait_prefix('CONNECTED ', timeout=8.0)

    def _reader(self):
        for line in self.proc.stdout:
            s = line.rstrip('\r\n')
            self.history.append(s)
            self.q.put(s)
        self.q.put(None)

    def send(self, cmd: str):
        self.proc.stdin.write(cmd + '\n')
        self.proc.stdin.flush()

    def wait_prefix(self, prefix: str, timeout=8.0) -> str:
        for idx, item in enumerate(self.pending):
            if item.startswith(prefix):
                return self.pending.pop(idx)
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f'{self.name}: timeout waiting for {prefix!r}; history={self.history[-15:]}')
            try:
                item = self.q.get(timeout=rem)
            except queue.Empty:
                raise TimeoutError(f'{self.name}: timeout waiting for {prefix!r}; history={self.history[-15:]}') from None
            if item is None:
                self._stderr.flush()
                raise EOFError(
                    f'{self.name}: EOF waiting for {prefix!r}; stderr={self._stderr_path.read_text(errors="replace")}'
                )
            if item.startswith(prefix):
                return item
            self.pending.append(item)

    def cmd(self, command: str, prefix: str, timeout=8.0) -> str:
        self.send(command)
        return self.wait_prefix(prefix, timeout=timeout)

    def drain_matching(self, prefix: str) -> list:
        while True:
            try:
                item = self.q.get_nowait()
            except queue.Empty:
                break
            if item is not None:
                self.pending.append(item)
        out = []
        keep = []
        for item in self.pending:
            if item.startswith(prefix):
                out.append(item)
            else:
                keep.append(item)
        self.pending = keep
        return out

    def control_state(self) -> int:
        line = self.cmd('CONTROL_STATE', 'CTRL ')
        parts = dict(kv.split('=') for kv in line.split()[1:])
        assert int(parts['rc']) == SX_OK
        return int(parts['state'])

    def method_path(self, slot: int, method: int):
        line = self.cmd(f'METHOD_PATH {slot} {method}', 'MPATH ')
        parts = dict(kv.split('=') for kv in line.split()[1:])
        return int(parts['rc']), int(parts['route']), int(parts['reason'])

    def event_path(self, slot: int, event: int):
        line = self.cmd(f'EVENT_PATH {slot} {event}', 'EPATH ')
        parts = dict(kv.split('=') for kv in line.split()[1:])
        return int(parts['rc']), int(parts['route']), int(parts['reason'])

    def deinit(self, timeout=8.0):
        if self.proc.poll() is None:
            line = self.cmd('DEINIT', 'DEINIT_RC ', timeout=timeout)
            assert int(line.split()[1]) == SX_OK, line
            self.proc.wait(timeout=5)
        if not self._stderr.closed:
            self._stderr.close()

    def kill(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)
        if not self._stderr.closed:
            self._stderr.close()


def test_pr056_event_path_and_saturated_callback_isolation(driver: Path, bin_dir: Path, work: Path):
    log_dir = work / 'pr056'
    log_dir.mkdir()
    sock = log_dir / 'd.sock'
    udp_port = reserve_port(socket.SOCK_DGRAM)
    cfg = log_dir / 'app.toml'
    cfg.write_text(
        f"schema_version = 1\n"
        f"[sdk]\nio_workers = 1\ncontrol_workers = 2\nbusiness_workers = 1\nsubscription_workers = 1\ncontrol_timeout_ms = 600\n"
        f"[[domains]]\nname = 'pr056'\ninterface = '{iface_name()}'\naddress = '127.0.0.1'\n"
        f"[[services]]\ndomain = 'pr056'\nservice_id = 0x5600\ninstance_id = 1\nmajor = 1\nudp_port = {udp_port}\ngroups = [1]\n"
        f"[[services.methods]]\nid = 1\ntransport = 'udp'\n"
        f"[[services.methods]]\nid = 2\ntransport = 'udp'\n"
        f"[[services.methods]]\nid = 3\ntransport = 'udp'\n"
        f"[[services.events]]\nid = 32769\ntransport = 'udp'\ngroups = [1]\n"
        f"[[services.events]]\nid = 32770\ntransport = 'udp'\ngroups = [1]\n"
        f"[[services.events]]\nid = 32771\ntransport = 'udp'\ngroups = [1]\n"
        f"[[services.fields]]\ngetter = 2\nsetter = 3\nnotifier = 32770\n"
    )
    daemon = DaemonRunner(bin_dir, sock, log_dir).start()
    prov = cons = None
    try:
        prov = CAppRunner(driver, sock, 'pr056-prov', cfg, log_dir)
        cons = CAppRunner(driver, sock, 'pr056-cons', cfg, log_dir)
        assert prov.cmd('REG_RR 0x5600 1 p56 0', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert prov.cmd('REG_FIELD 0x5600 2 3 32770 init56', 'REG_FIELD_RC ') == 'REG_FIELD_RC 0'
        assert prov.cmd('OFFER 0x5600', 'OFFER_RC ') == 'OFFER_RC 0'

        wline = cons.cmd('WATCH 0 0x5600', 'WATCH_RC ')
        assert int(wline.split()[1]) == SX_OK
        cons.wait_prefix('WATCH_EVENT svc=22016 kind=0 ')

        # Invalid event ID & pre-subscribe NotSubscribed status.
        assert cons.event_path(0, 1) == (SX_OK, SX_ROUTE_UNAVAILABLE, SX_UNAVAILABLE_INVALID_EVENT)
        assert cons.event_path(0, 32769) == (SX_OK, SX_ROUTE_UNAVAILABLE, SX_UNAVAILABLE_NOT_SUBSCRIBED)

        # Subscribe ordinary event 32769 and Field notifier 32770.
        assert cons.cmd('SUB 0 32769 0 1', 'SUB_RC ') == 'SUB_RC 0'
        assert cons.cmd('WAIT_SUB 0 32769 3000', 'WAIT_SUB_RC ') == 'WAIT_SUB_RC 0'
        assert cons.event_path(0, 32769) == (SX_OK, SX_ROUTE_CENTRALIZED, SX_UNAVAILABLE_NONE)

        assert cons.cmd('SUB 0 32770 0 0', 'SUB_RC ') == 'SUB_RC 0'
        assert cons.cmd('WAIT_SUB 0 32770 3000', 'WAIT_SUB_RC ') == 'WAIT_SUB_RC 0'
        cons.wait_prefix('EV_NOTE event=32770 ')
        assert cons.event_path(0, 32770) == (SX_OK, SX_ROUTE_CENTRALIZED, SX_UNAVAILABLE_NONE)

        # First publish on 32769 registers event resource and upgrades 32769 to DirectOnline,
        # while Field notifier 32770 remains Centralized.
        assert prov.cmd('PUB 0x5600 32769 warm', 'PUB_DONE ') == 'PUB_DONE 0'
        cons.wait_prefix('EV_NOTE event=32769 ')
        deadline = time.monotonic() + 3.0
        while cons.event_path(0, 32769)[1] != SX_ROUTE_DIRECT_ONLINE:
            assert time.monotonic() < deadline, '32769 failed to upgrade to DirectOnline'
            time.sleep(0.01)
        assert cons.event_path(0, 32770) == (SX_OK, SX_ROUTE_CENTRALIZED, SX_UNAVAILABLE_NONE)

        # Block sole business_workers=1 (via BLOCK: event) and sole subscription_workers=1 (via 32771).
        assert prov.cmd('PUB 0x5600 32769 BLOCK:hold', 'PUB_DONE ') == 'PUB_DONE 0'
        cons.wait_prefix('BIZ_BLOCKED', timeout=3.0)
        assert cons.cmd('SUB 0 32771 1 0', 'SUB_RC ') == 'SUB_RC 0'
        cons.wait_prefix('SUB_BLOCKED', timeout=3.0)

        # Interleave domain pause/resume (simulating interface/domain unavailability) while both
        # single-worker callback pools remain completely blocked!
        for _ in range(2):
            t0 = time.monotonic()
            daemon.ctl('domain', 'pause', 'pr056')
            cons.wait_prefix('WATCH_EVENT svc=22016 kind=1 ', timeout=0.5)
            assert (time.monotonic() - t0) < 0.25, 'domain unavailability delayed by blocked workers'
            assert cons.control_state() == SX_CONTROL_ONLINE

            t1 = time.monotonic()
            daemon.ctl('domain', 'resume', 'pr056')
            cons.wait_prefix('WATCH_EVENT svc=22016 kind=0 ', timeout=0.5)
            assert (time.monotonic() - t1) < 0.25, 'domain recovery delayed by blocked workers'
            assert cons.control_state() == SX_CONTROL_ONLINE

        cons.cmd('OPEN_GATES', 'GATES_OPENED')
        cons.deinit()
        prov.deinit()
    finally:
        if cons:
            cons.kill()
        if prov:
            prov.kill()
        daemon.stop()


def test_pr010_daemon_restart_method_race_and_late_reply_isolation(driver: Path, bin_dir: Path, work: Path):
    log_dir = work / 'pr010'
    log_dir.mkdir()
    sock = log_dir / 'd.sock'
    shared_port = reserve_port(socket.SOCK_STREAM)
    side_ports = [reserve_port(socket.SOCK_STREAM) for _ in range(3)]

    def write_prov_cfg(idx: int) -> Path:
        p = log_dir / f'prov-{idx}.toml'
        p.write_text(
            f"schema_version = 1\n"
            f"[sdk]\ncontrol_timeout_ms = 700\n"
            f"[[domains]]\nname = 'pr010'\ninterface = '{iface_name()}'\naddress = '127.0.0.1'\n"
            f"[[services]]\ndomain = 'pr010'\nservice_id = 0x5200\ninstance_id = 1\nmajor = 1\ntcp_port = {shared_port}\n"
            f"[[services.methods]]\nid = 1\ntransport = 'tcp'\n"
            f"[[services]]\ndomain = 'pr010'\nservice_id = {0x5210 + idx}\ninstance_id = 1\nmajor = 1\ntcp_port = {side_ports[idx]}\n"
            f"[[services.methods]]\nid = 1\ntransport = 'tcp'\n"
        )
        return p

    cons_cfg = log_dir / 'cons.toml'
    cons_text = [
        "schema_version = 1",
        "[sdk]",
        "control_timeout_ms = 700",
        "[[domains]]",
        "name = 'pr010'",
        f"interface = '{iface_name()}'",
        "address = '127.0.0.1'",
        "[[services]]",
        "domain = 'pr010'",
        "service_id = 0x5200",
        "instance_id = 1",
        "major = 1",
        f"tcp_port = {shared_port}",
        "[[services.methods]]",
        "id = 1",
        "transport = 'tcp'",
    ]
    for idx in range(3):
        cons_text.extend([
            "[[services]]",
            "domain = 'pr010'",
            f"service_id = {0x5210 + idx}",
            "instance_id = 1",
            "major = 1",
            f"tcp_port = {side_ports[idx]}",
            "[[services.methods]]",
            "id = 1",
            "transport = 'tcp'",
        ])
    cons_cfg.write_text('\n'.join(cons_text) + '\n')

    daemon = DaemonRunner(bin_dir, sock, log_dir).start()
    apps = []
    try:
        p0 = CAppRunner(driver, sock, 'pr010-p0', write_prov_cfg(0), log_dir)
        apps.append(p0)
        assert p0.cmd('REG_RR 0x5200 1 p0 1', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert p0.cmd('REG_RR 0x5210 1 s0 0', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert p0.cmd('OFFER 0x5200', 'OFFER_RC ') == 'OFFER_RC 0'
        assert p0.cmd('OFFER 0x5210', 'OFFER_RC ') == 'OFFER_RC 0'

        c0 = CAppRunner(driver, sock, 'pr010-c0', cons_cfg, log_dir)
        apps.append(c0)
        assert c0.cmd('RESOLVE 0 0x5200 3000', 'RESOLVE_RC ') == 'RESOLVE_RC 0'
        deadline = time.monotonic() + 3.0
        while c0.method_path(0, 1)[1] != SX_ROUTE_DIRECT_ONLINE:
            assert time.monotonic() < deadline, 'pre-restart direct route not established'
            time.sleep(0.01)

        # Submit in-flight pre-restart call held in deferred slot 0 on p0.
        assert c0.cmd('CALL 0 1 77 HOLD:pre 10000', 'CALL_SUBMIT_RC ') == 'CALL_SUBMIT_RC 0'
        p0.wait_prefix('DEFERRED 0 ')

        # Abruptly crash daemon with SIGKILL!
        daemon.kill()
        done_pre = c0.wait_prefix('CALL_DONE ctx=77 ', timeout=5.0)
        assert f'err={SX_DISCONNECTED}' in done_pre, done_pre
        assert c0.method_path(0, 1) == (SX_OK, SX_ROUTE_UNAVAILABLE, SX_UNAVAILABLE_TOKEN_RELEASED)
        assert c0.cmd('CALL 0 1 78 after 1000', 'CALL_SUBMIT_RC ') == f'CALL_SUBMIT_RC {SX_STALE_HANDLE}'

        # Restart daemon and race rival provider OS processes p1 and p2 against reconnecting p0!
        daemon = DaemonRunner(bin_dir, sock, log_dir).start(unlink_stale=True)
        p1 = CAppRunner(driver, sock, 'pr010-p1', write_prov_cfg(1), log_dir)
        p2 = CAppRunner(driver, sock, 'pr010-p2', write_prov_cfg(2), log_dir)
        apps.extend([p1, p2])
        assert p1.cmd('REG_RR 0x5211 1 s1 0', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert p1.cmd('OFFER 0x5211', 'OFFER_RC ') == 'OFFER_RC 0'
        assert p2.cmd('REG_RR 0x5212 1 s2 0', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert p2.cmd('OFFER 0x5212', 'OFFER_RC ') == 'OFFER_RC 0'

        results = {}
        bar = threading.Barrier(2)

        def claim(idx, app):
            bar.wait()
            rc = int(app.cmd(f'REG_RR 0x5200 1 p{idx} 1', 'REG_RR_RC ').split()[1])
            if rc == SX_OK:
                assert app.cmd('OFFER 0x5200', 'OFFER_RC ') == 'OFFER_RC 0'
            results[idx] = rc

        t1 = threading.Thread(target=claim, args=(1, p1))
        t2 = threading.Thread(target=claim, args=(2, p2))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        rival_wins = [idx for idx, rc in results.items() if rc == SX_OK]
        for idx, rc in results.items():
            assert rc in (SX_OK, SX_CONFLICT), (idx, rc)
        assert len(rival_wins) <= 1, results

        if not rival_wins:
            deadline = time.monotonic() + 5.0
            while p0.control_state() != SX_CONTROL_ONLINE:
                assert time.monotonic() < deadline
                time.sleep(0.02)
            winner_tag = 'p0'
            winner_app = p0
        else:
            time.sleep(0.25)
            assert p0.control_state() != SX_CONTROL_ONLINE
            winner_tag = f'p{rival_wins[0]}'
            winner_app = p1 if rival_wins[0] == 1 else p2

        c_post = CAppRunner(driver, sock, 'pr010-cpost', cons_cfg, log_dir)
        apps.append(c_post)
        assert c_post.cmd('RESOLVE 0 0x5200 5000', 'RESOLVE_RC ') == 'RESOLVE_RC 0'

        # Verify losing providers' side services 0x5211 and 0x5212 remain uncorrupted.
        for side_idx in (1, 2):
            assert c_post.cmd(f'RESOLVE {side_idx} {0x5210 + side_idx} 3000', 'RESOLVE_RC ') == 'RESOLVE_RC 0'
            assert c_post.cmd(f'CALL {side_idx} 1 {100 + side_idx} ok 3000', 'CALL_SUBMIT_RC ') == 'CALL_SUBMIT_RC 0'
            line = c_post.wait_prefix(f'CALL_DONE ctx={100 + side_idx} ')
            assert f'err=0 body=s{side_idx}:ok' in line, line

        # Hold a post-restart call in flight on winner_app while p0 attempts late pre-restart reply!
        assert c_post.cmd('CALL 0 1 901 HOLD:post 5000', 'CALL_SUBMIT_RC ') == 'CALL_SUBMIT_RC 0'
        post_def = winner_app.wait_prefix('DEFERRED ')
        post_slot = int(post_def.split()[1])

        late_rc = int(p0.cmd('COMPLETE_DEFER 0 STALE', 'DEFER_COMPLETE_RC ').split()[1])
        assert late_rc != SX_OK, 'pre-restart deferred reply must be rejected after daemon restart'
        time.sleep(0.05)
        assert not c_post.drain_matching('CALL_DONE ctx=901 '), 'late pre-restart reply leaked into post-restart call'

        assert winner_app.cmd(f'COMPLETE_DEFER {post_slot} FRESH', 'DEFER_COMPLETE_RC ') == 'DEFER_COMPLETE_RC 0'
        post_done = c_post.wait_prefix('CALL_DONE ctx=901 ')
        assert 'err=0 body=FRESH' in post_done, post_done

        if rival_wins:
            # Release p0's conflicted method offline and confirm p0's remaining 0x5210 reconciles cleanly.
            assert p0.cmd('STOP_OFFER 0x5200', 'STOP_OFFER_RC ') == 'STOP_OFFER_RC 0'
            assert p0.cmd('UNREG 0x5200 1', 'UNREG_RC ') == 'UNREG_RC 0'
            deadline = time.monotonic() + 5.0
            while p0.control_state() != SX_CONTROL_ONLINE:
                assert time.monotonic() < deadline
                time.sleep(0.02)
            assert c_post.cmd('RESOLVE 3 0x5210 3000', 'RESOLVE_RC ') == 'RESOLVE_RC 0'
            assert c_post.cmd('CALL 3 1 103 rec 3000', 'CALL_SUBMIT_RC ') == 'CALL_SUBMIT_RC 0'
            assert 'err=0 body=s0:rec' in c_post.wait_prefix('CALL_DONE ctx=103 ')
        else:
            assert winner_tag == 'p0'

        for app in reversed(apps):
            app.deinit()
        apps.clear()
        snap = daemon.status()
        assert snap['pending_calls'] == 0, snap
    finally:
        for app in apps:
            app.kill()
        daemon.stop()


def test_pr011_hybrid_fanout_and_cross_process_revocation(driver: Path, bin_dir: Path, work: Path):
    log_dir = work / 'pr011'
    log_dir.mkdir()
    sock_prov = log_dir / 'prov.sock'
    sock_rem = log_dir / 'rem.sock'

    sd_prov = reserve_port(socket.SOCK_DGRAM)
    sd_rem = reserve_port(socket.SOCK_DGRAM)
    while sd_rem == sd_prov:
        sd_rem = reserve_port(socket.SOCK_DGRAM)
    udp_data = reserve_port(socket.SOCK_DGRAM)
    tcp_data = reserve_port(socket.SOCK_STREAM)
    mcast = '239.255.43.92'

    sm = (
        "state_machine={window_size_valid=2,window_size_init=1,window_size_invalid=1,"
        "min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,"
        "max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}"
    )
    e2e_udp = f"e2e = {{ profile = 'p04', data_id = 201, min_data_length = 160, max_data_length = 4096, max_delta_counter = 3, {sm} }}"
    e2e_tcp = f"e2e = {{ profile = 'p04', data_id = 202, min_data_length = 160, max_data_length = 4096, max_delta_counter = 3, {sm} }}"

    local_cfg = log_dir / 'local.toml'
    local_cfg.write_text(
        f"schema_version = 1\n"
        f"[sdk]\ncontrol_timeout_ms = 800\n"
        f"[[domains]]\nname = 'hybrid'\ninterface = '{iface_name()}'\naddress = '127.0.0.1'\n"
        f"[domains.discovery]\nlocal_port = {sd_prov}\ntarget = '{mcast}:{sd_rem}'\n"
        f"[domains.discovery.offer]\ninitial_delay_min_ms = 0\ninitial_delay_max_ms = 0\ncyclic_offer_ms = 100\n"
        f"[[services]]\ndomain = 'hybrid'\nservice_id = 0x5220\ninstance_id = 1\nmajor = 1\n"
        f"udp_port = {udp_data}\ntcp_port = {tcp_data}\ngroups = [1, 2]\n"
        f"[[services.methods]]\nid = 1\ntransport = 'udp'\n"
        f"[[services.events]]\nid = 32769\ngroups = [1]\ntransport = 'udp'\n{e2e_udp}\n"
        f"[[services.events]]\nid = 32770\ngroups = [2]\ntransport = 'tcp'\n{e2e_tcp}\n"
        f"[[services.events]]\nid = 32771\ngroups = [1]\ntransport = 'udp'\n"
    )

    remote_cfg = log_dir / 'remote.toml'
    remote_cfg.write_text(
        f"schema_version = 1\n"
        f"[sdk]\ncontrol_timeout_ms = 800\n"
        f"[[domains]]\nname = 'hybrid'\ninterface = '{iface_name()}'\naddress = '127.0.0.1'\n"
        f"[domains.discovery]\nlocal_port = {sd_rem}\ntarget = '{mcast}:{sd_prov}'\n"
        f"[domains.discovery.find]\ninitial_delay_min_ms = 0\ninitial_delay_max_ms = 0\nrepetitions = 3\nrepetition_base_ms = 50\n"
        f"[[remote_services]]\ndomain = 'hybrid'\nservice_id = 0x5220\ninstance_id = 1\nmajor = 1\ngroups = [1, 2]\n"
        f"[[remote_services.methods]]\nid = 1\ntransport = 'udp'\n"
        f"[[remote_services.events]]\nid = 32769\ngroups = [1]\ntransport = 'udp'\n{e2e_udp}\n"
        f"[[remote_services.events]]\nid = 32770\ngroups = [2]\ntransport = 'tcp'\n{e2e_tcp}\n"
        f"[[remote_services.events]]\nid = 32771\ngroups = [1]\ntransport = 'udp'\n"
    )

    d_prov = DaemonRunner(bin_dir, sock_prov, log_dir).start()
    d_rem = DaemonRunner(bin_dir, sock_rem, log_dir).start()
    apps = []
    try:
        prov = CAppRunner(driver, sock_prov, 'hyb-prov', local_cfg, log_dir)
        dsub_a = CAppRunner(driver, sock_prov, 'hyb-dir-a', local_cfg, log_dir)
        dsub_b = CAppRunner(driver, sock_prov, 'hyb-dir-b', local_cfg, log_dir)
        rsub = CAppRunner(driver, sock_rem, 'hyb-rem', remote_cfg, log_dir)
        apps.extend([prov, dsub_a, dsub_b, rsub])

        assert prov.cmd('REG_RR 0x5220 1 hp 0', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert prov.cmd('OFFER 0x5220', 'OFFER_RC ') == 'OFFER_RC 0'

        events = (32769, 32770, 32771)
        for sub in (dsub_a, dsub_b, rsub):
            assert sub.cmd('RESOLVE 0 0x5220 5000', 'RESOLVE_RC ') == 'RESOLVE_RC 0'
            for ev in events:
                assert sub.cmd(f'SUB 0 {ev} 0 0', 'SUB_RC ') == 'SUB_RC 0'
            for ev in events:
                assert sub.cmd(f'WAIT_SUB 0 {ev} 5000', 'WAIT_SUB_RC ') == 'WAIT_SUB_RC 0'

        # Warmup publication installs local direct grants for dsub_a & dsub_b and syncs E2E counters.
        for ev in events:
            assert prov.cmd(f'PUB 0x5220 {ev} warmup-sync', 'PUB_DONE ') == 'PUB_DONE 0'
        for sub in (dsub_a, dsub_b, rsub):
            for ev in events:
                sub.wait_prefix(f'EV_NOTE event={ev} ')

        deadline = time.monotonic() + 3.0
        while any(s.event_path(0, ev)[1] != SX_ROUTE_DIRECT_ONLINE for s in (dsub_a, dsub_b) for ev in events):
            assert time.monotonic() < deadline, 'local subscribers did not reach DirectOnline'
            time.sleep(0.01)
        for ev in events:
            assert rsub.event_path(0, ev) == (SX_OK, SX_ROUTE_CENTRALIZED, SX_UNAVAILABLE_NONE)

        # Simultaneous fan-out: 8 rounds across E2E UDP (32769), E2E TCP (32770), and UDP TP 2400B (32771).
        rounds = 8
        tp_csum = fnv1a_32(bytes([0x6B]) * 2400)
        for r in range(rounds):
            assert prov.cmd(f'PUB 0x5220 32769 udp-e2e-{r}', 'PUB_DONE ') == 'PUB_DONE 0'
            assert prov.cmd(f'PUB 0x5220 32770 tcp-e2e-{r}', 'PUB_DONE ') == 'PUB_DONE 0'
            assert prov.cmd('PUB 0x5220 32771 fill:2400:6b', 'PUB_DONE ') == 'PUB_DONE 0'

        for sub in (dsub_a, dsub_b, rsub):
            for r in range(rounds):
                u = sub.wait_prefix('EV_NOTE event=32769 ')
                assert f'prof={SX_E2E_OK} sm={SX_SM_VALID}' in u and f'head=udp-e2e-{r}' in u, (sub.name, u)
                t = sub.wait_prefix('EV_NOTE event=32770 ')
                assert f'prof={SX_E2E_OK} sm={SX_SM_VALID}' in t and f'head=tcp-e2e-{r}' in t, (sub.name, t)
                tp = sub.wait_prefix('EV_NOTE event=32771 ')
                assert f'len=2400 prof={SX_E2E_UNPROTECTED}' in tp and f'csum={tp_csum:08x}' in tp, (sub.name, tp)

        # Confirm zero duplicate notifications arrived on any subscriber.
        time.sleep(0.06)
        for sub in (dsub_a, dsub_b, rsub):
            dups = sub.drain_matching('EV_NOTE ')
            assert not dups, f'{sub.name} received duplicate notifications: {dups}'

        # Cross-process concurrent revocation:
        # dsub_a unsubscribes & releases token while dsub_b is killed abruptly (SIGKILL) and provider publishes!
        def unsub_a():
            for ev in events:
                assert dsub_a.cmd(f'UNSUB 0 {ev}', 'UNSUB_RC ') == 'UNSUB_RC 0'
                assert dsub_a.event_path(0, ev) == (SX_OK, SX_ROUTE_UNAVAILABLE, SX_UNAVAILABLE_NOT_SUBSCRIBED)
            assert dsub_a.cmd('RELEASE_TOK 0', 'RELEASE_TOK_RC ') == 'RELEASE_TOK_RC 0'

        ta = threading.Thread(target=unsub_a)
        ta.start()
        dsub_b.kill()
        apps.remove(dsub_b)
        for r in range(3):
            assert prov.cmd(f'PUB 0x5220 32769 rev-{r}', 'PUB_DONE ') == 'PUB_DONE 0'
            assert prov.cmd(f'PUB 0x5220 32770 rev-{r}', 'PUB_DONE ') == 'PUB_DONE 0'
        ta.join()

        # Remote subscriber still receives all 3 concurrent-revocation E2E UDP & TCP notifications cleanly!
        for r in range(3):
            assert f'prof={SX_E2E_OK}' in rsub.wait_prefix('EV_NOTE event=32769 ')
            assert f'prof={SX_E2E_OK}' in rsub.wait_prefix('EV_NOTE event=32770 ')
        # Events published concurrently before unsub_a completed may legally arrive at dsub_a;
        # drain those first, then verify publications issued after UNSUB + RELEASE_TOK never arrive.
        time.sleep(0.05)
        pre_unsub = dsub_a.drain_matching('EV_NOTE ')
        assert all('head=rev-' in note for note in pre_unsub), pre_unsub
        assert prov.cmd('PUB 0x5220 32769 post-unsub', 'PUB_DONE ') == 'PUB_DONE 0'
        assert prov.cmd('PUB 0x5220 32770 post-unsub', 'PUB_DONE ') == 'PUB_DONE 0'
        u_post = rsub.wait_prefix('EV_NOTE event=32769 ')
        t_post = rsub.wait_prefix('EV_NOTE event=32770 ')
        assert f'prof={SX_E2E_OK}' in u_post and 'head=post-unsub' in u_post, u_post
        assert f'prof={SX_E2E_OK}' in t_post and 'head=post-unsub' in t_post, t_post
        time.sleep(0.05)
        assert not dsub_a.drain_matching('EV_NOTE '), 'unsubscribed dsub_a received post-unsubscribe event'

        dsub_a.deinit()
        apps.remove(dsub_a)
        rsub.deinit()
        apps.remove(rsub)
        prov.deinit()
        apps.remove(prov)

        # Verify complete session/subscription/grant/token resource return-to-zero on both daemons.
        deadline = time.monotonic() + 3.0
        for d in (d_prov, d_rem):
            while True:
                snap = d.status()
                if (snap.get('applications') == 0
                        and snap.get('pending_calls') == 0
                        and snap.get('resources') == 0
                        and snap.get('direct', {}).get('active_grants') == 0
                        and not snap.get('items', {}).get('subscriptions')):
                    break
                assert time.monotonic() < deadline, f'leaked daemon resources: {snap}'
                time.sleep(0.02)
    finally:
        for app in apps:
            app.kill()
        d_prov.stop()
        d_rem.stop()


def test_pr012_recovery_orders_and_fresh_app_lifecycle(driver: Path, bin_dir: Path, work: Path):
    log_dir = work / 'pr012'
    log_dir.mkdir()
    sock = log_dir / 'd.sock'
    tcp_port = reserve_port(socket.SOCK_STREAM)
    conflict_port = reserve_port(socket.SOCK_STREAM)

    cfg = log_dir / 'app.toml'
    cfg.write_text(
        f"schema_version = 1\n"
        f"[sdk]\ncontrol_timeout_ms = 600\n"
        f"[[domains]]\nname = 'pr012'\ninterface = '{iface_name()}'\naddress = '127.0.0.1'\n"
        f"[[services]]\ndomain = 'pr012'\nservice_id = 0x5300\ninstance_id = 1\nmajor = 1\ntcp_port = {tcp_port}\ngroups = [1]\n"
        f"[[services.methods]]\nid = 1\ntransport = 'tcp'\n"
        f"[[services.methods]]\nid = 2\ntransport = 'tcp'\n"
        f"[[services.methods]]\nid = 3\ntransport = 'tcp'\n"
        f"[[services.events]]\nid = 32769\ntransport = 'tcp'\ngroups = [1]\n"
        f"[[services.events]]\nid = 32770\ntransport = 'tcp'\ngroups = [1]\n"
        f"[[services.fields]]\ngetter = 2\nsetter = 3\nnotifier = 32770\n"
    )
    bad_cfg = log_dir / 'conflict.toml'
    bad_cfg.write_text(cfg.read_text().replace(f'tcp_port = {tcp_port}', f'tcp_port = {conflict_port}'))

    daemon = DaemonRunner(bin_dir, sock, log_dir).start()
    apps = []
    try:
        # 1. Consumer-first watch before any provider exists.
        cons = CAppRunner(driver, sock, 'pr012-cons', cfg, log_dir)
        apps.append(cons)
        assert int(cons.cmd('WATCH 0 0x5300', 'WATCH_RC ').split()[1]) == SX_OK

        prov = CAppRunner(driver, sock, 'pr012-prov', cfg, log_dir)
        apps.append(prov)
        # Before explicit registration/offer, consumer watch must not fire Available.
        time.sleep(0.1)
        assert not [m for m in cons.drain_matching('WATCH_EVENT ') if 'kind=0 ' in m]

        assert prov.cmd('REG_RR 0x5300 1 p12 0', 'REG_RR_RC ') == 'REG_RR_RC 0'
        assert prov.cmd('REG_FIELD 0x5300 2 3 32770 f-init', 'REG_FIELD_RC ') == 'REG_FIELD_RC 0'
        assert prov.cmd('OFFER 0x5300', 'OFFER_RC ') == 'OFFER_RC 0'
        cons.wait_prefix('WATCH_EVENT svc=21248 kind=0 ')

        # Runtime conflicting configuration attachment is rejected without disrupting active service.
        bad = CAppRunner(driver, sock, 'pr012-bad', bad_cfg, log_dir, expect_connect=False)
        err_line = bad.wait_prefix('CONNECT_ERR ')
        assert int(err_line.split()[1]) == SX_INVALID_CONFIG, err_line
        bad.kill()

        # Update Field via Setter, then perform daemon-only SIGKILL + restart with both C processes alive!
        assert cons.cmd('CALL 0 3 41 f-after-set 3000', 'CALL_SUBMIT_RC ') == 'CALL_SUBMIT_RC 0'
        assert 'err=0 body=f-after-set' in cons.wait_prefix('CALL_DONE ctx=41 ')

        daemon.kill()
        cons.wait_prefix('WATCH_EVENT svc=21248 kind=2 ')
        deadline = time.monotonic() + 3.0
        while prov.control_state() == SX_CONTROL_ONLINE or cons.control_state() == SX_CONTROL_ONLINE:
            assert time.monotonic() < deadline
            time.sleep(0.02)

        daemon = DaemonRunner(bin_dir, sock, log_dir).start(unlink_stale=True)
        deadline = time.monotonic() + 5.0
        while prov.control_state() != SX_CONTROL_ONLINE or cons.control_state() != SX_CONTROL_ONLINE:
            assert time.monotonic() < deadline
            time.sleep(0.02)

        # Re-resolve on the surviving consumer process: verify Field cached value and direct upgrade!
        assert cons.cmd('RESOLVE 1 0x5300 3000', 'RESOLVE_RC ') == 'RESOLVE_RC 0'
        assert cons.cmd('SUB 1 32769 0 0', 'SUB_RC ') == 'SUB_RC 0'
        assert cons.cmd('WAIT_SUB 1 32769 3000', 'WAIT_SUB_RC ') == 'WAIT_SUB_RC 0'
        assert prov.cmd('PUB 0x5300 32769 post-restart', 'PUB_DONE ') == 'PUB_DONE 0'
        cons.wait_prefix('EV_NOTE event=32769 ')
        deadline = time.monotonic() + 3.0
        while (cons.method_path(1, 1)[1] != SX_ROUTE_DIRECT_ONLINE
               or cons.event_path(1, 32769)[1] != SX_ROUTE_DIRECT_ONLINE):
            assert time.monotonic() < deadline
            time.sleep(0.01)

        assert cons.cmd('CALL 1 2 42 - 3000', 'CALL_SUBMIT_RC ') == 'CALL_SUBMIT_RC 0'
        assert 'err=0 body=f-after-set' in cons.wait_prefix('CALL_DONE ctx=42 ')

        # Exit provider process and re-attach a fresh process with the SAME name: must start clean!
        prov.deinit()
        apps.remove(prov)
        fresh = CAppRunner(driver, sock, 'pr012-prov', cfg, log_dir)
        apps.append(fresh)
        assert cons.cmd('RESOLVE 2 0x5300 180', 'RESOLVE_RC ') == f'RESOLVE_RC {SX_TIMEOUT}'

        fresh.deinit()
        apps.remove(fresh)
        cons.deinit()
        apps.remove(cons)
    finally:
        for app in apps:
            app.kill()
        daemon.stop()


def main():
    bin_dir = ROOT / 'target/debug'
    with tempfile.TemporaryDirectory(prefix='sx-lifecycle-closure-') as tmp:
        work = Path(tmp)
        driver = compile_driver(work, bin_dir)
        test_pr056_event_path_and_saturated_callback_isolation(driver, bin_dir, work)
        test_pr010_daemon_restart_method_race_and_late_reply_isolation(driver, bin_dir, work)
        test_pr011_hybrid_fanout_and_cross_process_revocation(driver, bin_dir, work)
        test_pr012_recovery_orders_and_fresh_app_lifecycle(driver, bin_dir, work)
    print(
        'PASS lifecycle_closure: event_path direct/centralized transitions, saturated-worker '
        'isolation, daemon-restart method race, hybrid direct+UDP+TCP E2E fan-out, and recovery orders'
    )


if __name__ == '__main__':
    main()
