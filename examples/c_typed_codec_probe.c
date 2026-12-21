#define _POSIX_C_SOURCE 200809L
/* Typed C application demonstrating SOME/IP serialization -> someipx send -> receive -> deserialization. */
#include "someipx.h"
#include "c_probe_helpers.h"
#include "idl/generated/vehicle.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static atomic_int g_bad = 0;
static atomic_int g_ff_done = 0;
static atomic_int g_rr_done = 0;
static atomic_int g_setter_done = 0;
static atomic_int g_getter_done = 0;
static atomic_int g_event_temp_done = 0;
static atomic_int g_field_rev_done = 0;

static void pause_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static void check(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "c_typed_codec_probe failure: %s\n", what);
        exit(3);
    }
}

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    check(f != NULL, "open config");
    check(fseek(f, 0, SEEK_END) == 0, "seek config");
    long n = ftell(f);
    rewind(f);
    check(n >= 0, "config size");
    char *data = malloc((size_t)n + 1);
    check(data != NULL, "alloc config");
    check(fread(data, 1, (size_t)n, f) == (size_t)n, "read config");
    fclose(f);
    *len = (size_t)n;
    return data;
}

static void on_provider_request(void *user, const sx_app_request *in, sx_response *response) {
    (void)user;
    if (in->method == 1) {
        VehicleStatus req;
        if (vehicle_status_decode(in->data, in->len, &req) != SX_CODEC_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        if (req.speed_kph != 88.5f || req.gear != GEAR_POSITION_DRIVE ||
            memcmp(req.vin, "1HGCM82633A004352", 17) != 0 ||
            req.dtcs.len != 2 || req.dtcs.items[0] != 0x01020304U || req.dtcs.items[1] != 0xAABBCCDDU ||
            strcmp(req.label, "chassis-ok") != 0) {
            vehicle_status_free(&req);
            atomic_store(&g_bad, 1);
            return;
        }

        uint32_t resp_dtcs[3] = { req.dtcs.items[0], req.dtcs.items[1], 0xDEADBEEFU };
        VehicleStatus resp = {
            .speed_kph = req.speed_kph + 12.0f,
            .gear = GEAR_POSITION_NEUTRAL,
            .dtcs = { .items = resp_dtcs, .len = 3 },
            .label = "ack-from-provider"
        };
        memcpy(resp.vin, req.vin, 17);
        vehicle_status_free(&req);

        size_t needed = 0;
        if (vehicle_status_encode(&resp, NULL, 0, &needed) != SX_CODEC_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        uint8_t *buf = malloc(needed);
        if (!buf) {
            atomic_store(&g_bad, 1);
            return;
        }
        size_t actual = 0;
        if (vehicle_status_encode(&resp, buf, needed, &actual) != SX_CODEC_OK || actual != needed) {
            free(buf);
            atomic_store(&g_bad, 1);
            return;
        }
        if (sx_response_set(response, SX_RESPONSE, SX_RETURN_OK, buf, actual) != SX_OK) {
            atomic_store(&g_bad, 1);
        }
        free(buf);
        return;
    }

    if (in->method == 4) {
        DiagnosticMeta meta;
        if (diagnostic_meta_decode(in->data, in->len, &meta) != SX_CODEC_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        if (meta.error_code != 0x4242U || !meta.has_ecu_name ||
            strcmp(meta.ecu_name, "ECU-\xE4\xB8\xAD\xE6\x8E\xA7-01") != 0) {
            diagnostic_meta_free(&meta);
            atomic_store(&g_bad, 1);
            return;
        }
        diagnostic_meta_free(&meta);
        atomic_store(&g_ff_done, 1);
        return;
    }

    atomic_store(&g_bad, 1);
}

static void on_provider_setter(void *user, const sx_app_request *in, sx_response *response) {
    (void)user;
    GearPosition g = GEAR_POSITION_PARK;
    if (gear_position_decode(in->data, in->len, &g) != SX_CODEC_OK || g != GEAR_POSITION_REVERSE) {
        atomic_store(&g_bad, 1);
        return;
    }
    uint8_t buf[4];
    size_t out_len = 0;
    if (gear_position_encode(&g, buf, sizeof(buf), &out_len) != SX_CODEC_OK) {
        atomic_store(&g_bad, 1);
        return;
    }
    if (sx_response_set(response, SX_RESPONSE, SX_RETURN_OK, buf, out_len) != SX_OK) {
        atomic_store(&g_bad, 1);
    }
}

static void on_consumer_result(void *user, const sx_app_result *r) {
    (void)user;
    if (r->context == 1) {
        if (r->kind != SX_RESULT_RESPONSE || r->return_code != SX_RETURN_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        VehicleStatus resp;
        if (vehicle_status_decode(r->data, r->len, &resp) != SX_CODEC_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        if (resp.speed_kph != 100.5f || resp.gear != GEAR_POSITION_NEUTRAL ||
            memcmp(resp.vin, "1HGCM82633A004352", 17) != 0 ||
            resp.dtcs.len != 3 || resp.dtcs.items[2] != 0xDEADBEEFU ||
            strcmp(resp.label, "ack-from-provider") != 0) {
            atomic_store(&g_bad, 1);
        }
        vehicle_status_free(&resp);
        atomic_store(&g_rr_done, 1);
    } else if (r->context == 3) {
        GearPosition g = GEAR_POSITION_PARK;
        if (r->kind != SX_RESULT_RESPONSE || r->return_code != SX_RETURN_OK ||
            gear_position_decode(r->data, r->len, &g) != SX_CODEC_OK ||
            g != GEAR_POSITION_REVERSE) {
            atomic_store(&g_bad, 1);
        }
        atomic_store(&g_setter_done, 1);
    } else if (r->context == 2) {
        GearPosition g = GEAR_POSITION_PARK;
        if (r->kind != SX_RESULT_RESPONSE || r->return_code != SX_RETURN_OK ||
            gear_position_decode(r->data, r->len, &g) != SX_CODEC_OK ||
            g != GEAR_POSITION_REVERSE) {
            atomic_store(&g_bad, 1);
        }
        atomic_store(&g_getter_done, 1);
    }
}

static void on_consumer_event(void *user, const sx_event_notification *e) {
    (void)user;
    if (e->event == 32769) {
        SensorPayload payload;
        if (sensor_payload_decode(e->data, e->len, &payload) != SX_CODEC_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        if (payload.tag == SENSOR_PAYLOAD_TEMPERATURE && payload.data.temperature == 36.5f) {
            atomic_store(&g_event_temp_done, 1);
        }
        sensor_payload_free(&payload);
    } else if (e->event == 32770) {
        GearPosition g = GEAR_POSITION_PARK;
        if (gear_position_decode(e->data, e->len, &g) != SX_CODEC_OK) {
            atomic_store(&g_bad, 1);
            return;
        }
        if (g == GEAR_POSITION_REVERSE) {
            atomic_store(&g_field_rev_done, 1);
        }
    }
}

static void run_consumer_checks(sx_app *consumer, sx_service_id service, sx_app *both_provider) {
    sx_service_token *token = NULL;
    check(sx_app_resolve_service(consumer, probe_match(service), 3000, &token) == SX_OK, "resolve");
    check(probe_subscribe(consumer, token, 32769, on_consumer_event, NULL, 2000) == SX_OK, "subscribe event");
    check(probe_subscribe(consumer, token, 32770, on_consumer_event, NULL, 2000) == SX_OK, "subscribe field");

    if (both_provider != NULL) {
        SensorPayload ev = { .tag = SENSOR_PAYLOAD_TEMPERATURE, .data.temperature = 36.5f };
        uint8_t ev_buf[32];
        size_t ev_len = 0;
        check(sensor_payload_encode(&ev, ev_buf, sizeof(ev_buf), &ev_len) == SX_CODEC_OK, "encode event");
        check(probe_publish_event(both_provider, service, 32769, ev_buf, ev_len) == SX_OK, "publish event");
    }

    /* 1. Serialize VehicleStatus -> RR call -> deserialize response */
    uint32_t dtcs[2] = { 0x01020304U, 0xAABBCCDDU };
    VehicleStatus req = {
        .speed_kph = 88.5f,
        .gear = GEAR_POSITION_DRIVE,
        .vin = { '1','H','G','C','M','8','2','6','3','3','A','0','0','4','3','5','2' },
        .dtcs = { .items = dtcs, .len = 2 },
        .label = "chassis-ok"
    };
    size_t req_len = 0;
    check(vehicle_status_encode(&req, NULL, 0, &req_len) == SX_CODEC_OK, "size req");
    uint8_t *req_buf = malloc(req_len);
    check(req_buf != NULL, "alloc req");
    size_t written = 0;
    check(vehicle_status_encode(&req, req_buf, req_len, &written) == SX_CODEC_OK && written == req_len, "encode req");

    uint64_t req_id = 0;
    check(sx_app_call_with(consumer, token, 1, req_buf, written, 2000, 1, on_consumer_result, NULL, &req_id) == SX_OK, "call RR");
    free(req_buf);

    /* 2. Serialize TLV DiagnosticMeta (UTF-16LE little-endian optional string) -> FF post */
    DiagnosticMeta meta = {
        .error_code = 0x4242U,
        .has_ecu_name = true,
        .ecu_name = "ECU-\xE4\xB8\xAD\xE6\x8E\xA7-01"
    };
    uint8_t meta_buf[128];
    size_t meta_len = 0;
    check(diagnostic_meta_encode(&meta, meta_buf, sizeof(meta_buf), &meta_len) == SX_CODEC_OK, "encode meta");
    probe_completion ff_comp = {0};
    uint64_t ff_id = 0;
    check(sx_app_post(consumer, token, 4, meta_buf, meta_len, 2000, probe_completed, &ff_comp, &ff_id) == SX_OK, "post FF");
    check(probe_wait(&ff_comp) == SX_OK, "wait FF");

    /* 3. Serialize GearPosition -> Field Setter + Getter */
    GearPosition set_gear = GEAR_POSITION_REVERSE;
    uint8_t gear_buf[4];
    size_t gear_len = 0;
    check(gear_position_encode(&set_gear, gear_buf, sizeof(gear_buf), &gear_len) == SX_CODEC_OK, "encode gear");
    uint64_t set_id = 0, get_id = 0;
    check(sx_app_call_with(consumer, token, 3, gear_buf, gear_len, 2000, 3, on_consumer_result, NULL, &set_id) == SX_OK, "call setter");
    for (int i = 0; i < 3000 && !atomic_load(&g_setter_done); i++) pause_ms(1);
    check(atomic_load(&g_setter_done) == 1, "setter done");
    check(sx_app_call_with(consumer, token, 2, NULL, 0, 2000, 2, on_consumer_result, NULL, &get_id) == SX_OK, "call getter");

    for (int i = 0; i < 3000 && (!atomic_load(&g_rr_done) || !atomic_load(&g_getter_done) || !atomic_load(&g_field_rev_done) || !atomic_load(&g_event_temp_done)); i++) {
        pause_ms(1);
    }
    check(atomic_load(&g_rr_done) == 1, "RR done");
    check(atomic_load(&g_getter_done) == 1, "getter done");
    check(atomic_load(&g_field_rev_done) == 1, "field notify done");
    check(atomic_load(&g_event_temp_done) == 1, "event done");
    check(!atomic_load(&g_bad), "consumer invariants");

    check(sx_app_release_service(consumer, token) == SX_OK, "release token");
}

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: %s SOCKET CONFIG.toml [both|provider|consumer]\n", argv[0]);
        return 2;
    }
    const char *mode = argc == 4 ? argv[3] : "both";
    size_t cfg_len = 0;
    char *cfg = read_file(argv[2], &cfg_len);
    sx_service_id service = { 4660, 1, 1, 0 };
    sx_field_accessors field = { 1, 1, 1, 2, 3, 32770 };

    if (strcmp(mode, "both") == 0) {
        sx_app *provider = NULL, *consumer = NULL;
        check(sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]), (const uint8_t *)"c-typed-provider", 16, (const uint8_t *)cfg, cfg_len, &provider) == SX_OK, "connect provider");
        check(sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]), (const uint8_t *)"c-typed-consumer", 16, (const uint8_t *)cfg, cfg_len, &consumer) == SX_OK, "connect consumer");
        free(cfg);

        check(sx_app_register_request_handler(provider, service, 1, on_provider_request, NULL) == SX_OK, "reg RR");
        check(sx_app_register_request_handler(provider, service, 4, on_provider_request, NULL) == SX_OK, "reg FF");
        GearPosition init_gear = GEAR_POSITION_PARK;
        uint8_t init_buf[4];
        size_t init_len = 0;
        check(gear_position_encode(&init_gear, init_buf, sizeof(init_buf), &init_len) == SX_CODEC_OK, "encode init gear");
        check(sx_app_register_field(provider, service, field, 1, init_buf, init_len, on_provider_setter, NULL) == SX_OK, "reg field");
        check(sx_app_offer_service(provider, service) == SX_OK, "offer");

        run_consumer_checks(consumer, service, provider);
        for (int i = 0; i < 3000 && !atomic_load(&g_ff_done); i++) pause_ms(1);
        check(atomic_load(&g_ff_done) == 1 && !atomic_load(&g_bad), "provider invariants");

        check(sx_app_deinit(consumer) == SX_OK, "deinit consumer");
        check(sx_app_deinit(provider) == SX_OK, "deinit provider");
        printf("PASS C typed codec probe (both)\n");
        return 0;
    }

    if (strcmp(mode, "provider") == 0) {
        sx_app *provider = NULL;
        check(sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]), (const uint8_t *)"c-typed-provider", 16, (const uint8_t *)cfg, cfg_len, &provider) == SX_OK, "connect provider");
        free(cfg);
        check(sx_app_register_request_handler(provider, service, 1, on_provider_request, NULL) == SX_OK, "reg RR");
        check(sx_app_register_request_handler(provider, service, 4, on_provider_request, NULL) == SX_OK, "reg FF");
        GearPosition init_gear = GEAR_POSITION_PARK;
        uint8_t init_buf[4];
        size_t init_len = 0;
        check(gear_position_encode(&init_gear, init_buf, sizeof(init_buf), &init_len) == SX_CODEC_OK, "encode init gear");
        check(sx_app_register_field(provider, service, field, 1, init_buf, init_len, on_provider_setter, NULL) == SX_OK, "reg field");
        check(sx_app_offer_service(provider, service) == SX_OK, "offer");
        printf("READY\n");
        fflush(stdout);

        SensorPayload ev = { .tag = SENSOR_PAYLOAD_TEMPERATURE, .data.temperature = 36.5f };
        uint8_t ev_buf[32];
        size_t ev_len = 0;
        check(sensor_payload_encode(&ev, ev_buf, sizeof(ev_buf), &ev_len) == SX_CODEC_OK, "encode event");

        for (int i = 0; i < 100 && !atomic_load(&g_ff_done); i++) {
            (void)probe_publish_event(provider, service, 32769, ev_buf, ev_len);
            pause_ms(50);
        }
        for (int i = 0; i < 40; i++) {
            (void)probe_publish_event(provider, service, 32769, ev_buf, ev_len);
            pause_ms(25);
        }
        check(atomic_load(&g_ff_done) == 1 && !atomic_load(&g_bad), "provider cross-lang invariants");
        check(sx_app_deinit(provider) == SX_OK, "deinit provider");
        printf("PASS C typed codec probe (provider)\n");
        return 0;
    }

    if (strcmp(mode, "consumer") == 0) {
        sx_app *consumer = NULL;
        check(sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]), (const uint8_t *)"c-typed-consumer", 16, (const uint8_t *)cfg, cfg_len, &consumer) == SX_OK, "connect consumer");
        free(cfg);
        run_consumer_checks(consumer, service, NULL);
        check(sx_app_deinit(consumer) == SX_OK, "deinit consumer");
        printf("PASS C typed codec probe (consumer)\n");
        return 0;
    }

    free(cfg);
    fprintf(stderr, "unknown mode: %s\n", mode);
    return 2;
}
