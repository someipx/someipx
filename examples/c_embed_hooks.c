/* Verify C embedding hooks:
 *   threads: sx_set_thread_start_hook with minimal [sdk] (1,1,1,1) workers.
 *   log:     sx_set_log_handler before connect; no local app-*.log files created.
 */
#include "someipx.h"
#include "c_example_helpers.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void pause_ms(long n) {
  struct timespec t = {n / 1000, (n % 1000) * 1000000};
  nanosleep(&t, NULL);
}

static void check(int yes, const char *why) {
  if (!yes) {
    fprintf(stderr, "C embed hooks failure: %s\n", why);
    exit(3);
  }
}

static char *read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  check(f != NULL, "config open");
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  rewind(f);
  check(n >= 0, "config size");
  char *p = malloc((size_t)n + 1);
  check(p != NULL, "config allocation");
  check(fread(p, 1, (size_t)n, f) == (size_t)n, "config read");
  p[n] = '\0';
  fclose(f);
  *len = (size_t)n;
  return p;
}

typedef struct {
  atomic_int role_count[4];
  atomic_int bad_index;
  atomic_int bad_name;
} thread_stats;

static void on_thread_start(void *user, const sx_thread_start_info *info) {
  thread_stats *stats = user;
  if (!info || info->role < SX_THREAD_IO || info->role > SX_THREAD_SUBSCRIPTION) {
    atomic_store(&stats->bad_index, 1);
    return;
  }
  if (info->index != 0) {
    atomic_store(&stats->bad_index, 1);
  }
  if (!info->name || info->name_len == 0) {
    atomic_store(&stats->bad_name, 1);
  }
  atomic_fetch_add(&stats->role_count[info->role], 1);
}

typedef struct {
  sx_app *app;
  sx_service_id service;
  atomic_int active;
  atomic_int events;
  atomic_int failed;
} sub_state;

static void on_event(void *user, const sx_event_notification *e) {
  sub_state *s = user;
  if (!e || e->event != 32769 || e->len != 1 || e->data[0] != 0x2a) {
    atomic_store(&s->failed, 1);
  }
  atomic_fetch_add(&s->events, 1);
}

static void on_sub(void *user, const sx_subscription_status *st) {
  sub_state *s = user;
  if (st && st->kind == 1) {
    atomic_store(&s->failed, 1);
  }
  if (st && st->kind == 0 && st->state == SX_SUB_ACTIVE) {
    atomic_fetch_add(&s->active, 1);
  }
}

static void on_req(void *user, const sx_app_request *r, sx_response *resp) {
  (void)user;
  (void)sx_response_set(resp, SX_RESPONSE, SX_RETURN_OK, r->data, r->len);
}

static void run_threads_mode(const char *sock, const char *config_path) {
  size_t len = 0;
  char *config = read_file(config_path, &len);
  thread_stats stats;
  memset(&stats, 0, sizeof(stats));
  check(sx_set_thread_start_hook(on_thread_start, &stats) == SX_OK,
        "install thread start hook");

  sx_app *consumer = NULL;
  sx_app *provider = NULL;
  sx_service_id service = {4660, 1, 1, 0};

  check(sx_app_connect((const uint8_t *)sock, strlen(sock),
                       (const uint8_t *)"c-min-consumer", 14,
                       (const uint8_t *)config, len, &consumer) == SX_OK,
        "connect consumer");
  check(sx_app_connect((const uint8_t *)sock, strlen(sock),
                       (const uint8_t *)"c-min-provider", 14,
                       (const uint8_t *)config, len, &provider) == SX_OK,
        "connect provider");
  free(config);

  check(sx_app_register_request_handler(provider, service, 1, on_req, NULL) == SX_OK,
        "register request handler");
  check(sx_app_offer_service(provider, service) == SX_OK, "offer service");

  sx_service_token *token = NULL;
  check(sx_app_resolve_service(consumer, probe_match(service), 3000, &token) == SX_OK,
        "resolve service");

  sub_state sub;
  memset(&sub, 0, sizeof(sub));
  sub.app = consumer;
  sub.service = service;
  check(sx_app_subscribe(consumer, token, 32769, on_event, on_sub, &sub) == SX_OK,
        "subscribe");
  for (int i = 0; i < 3000 && atomic_load(&sub.active) < 1; i++) {
    pause_ms(1);
  }
  check(atomic_load(&sub.active) >= 1, "subscription active");

  uint8_t payload = 0x2a;
  check(probe_publish_event(provider, service, 32769, &payload, 1) == SX_OK,
        "publish event");
  for (int i = 0; i < 3000 && atomic_load(&sub.events) < 1; i++) {
    pause_ms(1);
  }
  check(atomic_load(&sub.events) >= 1 && !atomic_load(&sub.failed),
        "event received");

  check(sx_app_unsubscribe(consumer, token, 32769) == SX_OK, "unsubscribe");
  check(sx_app_release_service(consumer, token) == SX_OK, "release token");
  check(sx_app_deinit(consumer) == SX_OK, "consumer deinit");
  check(sx_app_stop_offer_service(provider, service) == SX_OK, "stop offer");
  check(sx_app_deinit(provider) == SX_OK, "provider deinit");
  check(sx_set_thread_start_hook(NULL, NULL) == SX_OK, "clear thread hook");

  check(!atomic_load(&stats.bad_index), "hook index must be 0");
  check(!atomic_load(&stats.bad_name), "hook name must be non-empty");
  /* Two apps each spawn (1 io, 1 control, 1 business); consumer also spawns 1 subscription. */
  check(atomic_load(&stats.role_count[SX_THREAD_IO]) == 2, "io hook count");
  check(atomic_load(&stats.role_count[SX_THREAD_CONTROL]) == 2, "control hook count");
  check(atomic_load(&stats.role_count[SX_THREAD_BUSINESS]) == 2, "business hook count");
  check(atomic_load(&stats.role_count[SX_THREAD_SUBSCRIPTION]) == 1, "subscription hook count");
  puts("PASS C thread_start_hook with minimal (1,1,1,1) SDK pools");
}

typedef struct {
  atomic_int total;
  atomic_int saw_sdk_c;
  atomic_int saw_sdk_call;
  atomic_int saw_tid;
  atomic_int saw_timestamps;
  atomic_int empty_fields;
  atomic_int leaked_payload;
  atomic_int blocking_forbidden;
} log_stats;

static void on_log(void *user, const sx_log_record *record) {
  log_stats *stats = user;
  /* Calling a blocking API inside the C log callback must be rejected. */
  if (sx_app_deinit(NULL) == SX_CALLBACK_FORBIDDEN) {
    atomic_fetch_add(&stats->blocking_forbidden, 1);
  }
  if (!record || !record->target || record->target_len == 0 ||
      !record->message || record->message_len == 0) {
    atomic_store(&stats->empty_fields, 1);
    return;
  }
  atomic_fetch_add(&stats->total, 1);
  if (record->wall_unix_ms > 0 && record->pid != 0) {
    atomic_fetch_add(&stats->saw_timestamps, 1);
  }
  if (record->has_thread_id && record->thread_id != 0) {
    atomic_fetch_add(&stats->saw_tid, 1);
  }
  if (record->target_len == 5 && memcmp(record->target, "sdk.c", 5) == 0) {
    atomic_fetch_add(&stats->saw_sdk_c, 1);
  }
  if (record->target_len == 8 && memcmp(record->target, "sdk.call", 8) == 0) {
    atomic_fetch_add(&stats->saw_sdk_call, 1);
  }
  /* Ensure opaque secret marker is never emitted by SDK logging. */
  const char *marker = "SECRET_PAYLOAD_MARKER";
  size_t mlen = strlen(marker);
  if (record->message_len >= mlen) {
    for (size_t i = 0; i <= record->message_len - mlen; i++) {
      if (memcmp(record->message + i, marker, mlen) == 0) {
        atomic_store(&stats->leaked_payload, 1);
        break;
      }
    }
  }
}

static void on_dummy_result(void *user, const sx_app_result *r) {
  (void)user;
  (void)r;
}

static void run_log_mode(const char *sock, const char *config_path) {
  size_t len = 0;
  char *config = read_file(config_path, &len);
  log_stats stats;
  memset(&stats, 0, sizeof(stats));

  check(sx_set_log_handler(on_log, &stats) == SX_OK, "install log handler");
  check(sx_set_log_level(SX_LOG_INFO) == SX_OK, "set log level");
  check(sx_set_log_level((sx_log_level)99) == SX_INVALID_ARGUMENT,
        "invalid log level rejected");
  const char *bad_spec = "not-a-level";
  check(sx_set_log_filter((const uint8_t *)bad_spec, strlen(bad_spec)) == SX_INVALID_CONFIG,
        "invalid log filter rejected");
  const char *filter_spec = "warn,sdk.c=warn,sdk.call=warn";
  check(sx_set_log_filter((const uint8_t *)filter_spec, strlen(filter_spec)) == SX_OK,
        "set log filter");
  const char *bad_rate = "0/500ms";
  check(sx_set_log_rate_limit((const uint8_t *)bad_rate, strlen(bad_rate)) == SX_INVALID_CONFIG,
        "invalid log rate limit rejected");
  const char *rate_off = "off";
  check(sx_set_log_rate_limit((const uint8_t *)rate_off, strlen(rate_off)) == SX_OK,
        "set log rate limit off");
  const char *rate_default = "default";
  check(sx_set_log_rate_limit((const uint8_t *)rate_default, strlen(rate_default)) == SX_OK,
        "restore default log rate limit");

  sx_app *app = NULL;
  check(sx_app_connect((const uint8_t *)sock, strlen(sock),
                       (const uint8_t *)"c-ext-log", 9,
                       (const uint8_t *)config, len, &app) == SX_OK,
        "connect with external log handler");
  free(config);

  /* Trigger a sanitized sdk.call local admission warning with a reserved method ID. */
  sx_service_id svc = {4660, 1, 1, 0};
  check(sx_app_register_request_handler(app, svc, 1, on_req, NULL) == SX_OK,
        "register request handler");
  check(sx_app_offer_service(app, svc) == SX_OK, "offer service");
  sx_service_token *token = NULL;
  check(sx_app_resolve_service(app, probe_match(svc), 3000, &token) == SX_OK,
        "resolve service");
  const char *secret = "SECRET_PAYLOAD_MARKER";
  uint64_t req_id = 0;
  int32_t rc = sx_app_call_with(app, token, 65535,
                                (const uint8_t *)secret, strlen(secret),
                                500, 0, on_dummy_result, NULL, &req_id);
  check(rc == SX_INVALID_CONFIG, "reserved method call rejected");

  /* Raising level to ERROR must suppress further WARN callbacks. */
  int before_mute = atomic_load(&stats.total);
  check(sx_set_log_level(SX_LOG_ERROR) == SX_OK, "mute warn via level");
  rc = sx_app_call_with(app, token, 65535,
                        (const uint8_t *)secret, strlen(secret),
                        500, 0, on_dummy_result, NULL, &req_id);
  check(rc == SX_INVALID_CONFIG, "reserved method call rejected while muted");
  check(atomic_load(&stats.total) == before_mute, "level filter suppressed warn");

  check(sx_set_log_level(SX_LOG_INFO) == SX_OK, "restore info level");
  check(sx_set_log_handler(NULL, NULL) == SX_OK, "clear external log handler");
  check(sx_app_release_service(app, token) == SX_OK, "release token");
  check(sx_app_deinit(app) == SX_OK, "deinit");

  check(atomic_load(&stats.total) > 0, "callback received log records");
  check(atomic_load(&stats.blocking_forbidden) == atomic_load(&stats.total),
        "sx_app_deinit inside log callback must return SX_CALLBACK_FORBIDDEN");
  check(atomic_load(&stats.saw_timestamps) == atomic_load(&stats.total),
        "all records carry wall_unix_ms and pid");
  check(atomic_load(&stats.saw_sdk_c) > 0, "saw sdk.c log");
  check(atomic_load(&stats.saw_sdk_call) > 0, "saw sdk.call log");
  check(atomic_load(&stats.saw_tid) > 0, "saw nonzero thread_id");
  check(!atomic_load(&stats.empty_fields), "no empty target or message");
  check(!atomic_load(&stats.leaked_payload), "no payload leaked in logs");
  puts("PASS C external log handler: sanitized callbacks, dual timestamps, dynamic filtering and clear");
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  if (strcmp(argv[1], "threads") == 0) {
    run_threads_mode(argv[2], argv[3]);
    return 0;
  }
  if (strcmp(argv[1], "log") == 0) {
    run_log_mode(argv[2], argv[3]);
    return 0;
  }
  return 2;
}
