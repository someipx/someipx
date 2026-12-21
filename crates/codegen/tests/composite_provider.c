/* The project's two compound-type probes use the generated C99 codec. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "someipx.h"
#include "ets.h"

static void echo(void *user, const sx_app_request *request, sx_response *response) {
    uint8_t output[1024];
    size_t length = 0;
    sx_codec_result rc;
    (void)user;
    if (request->method == 0x70) {
        Nested value;
        rc = nested_decode(request->data, request->len, &value);
        if (rc == SX_CODEC_OK) {
            rc = nested_encode(&value, output, sizeof(output), &length);
            nested_free(&value);
        }
    } else {
        Tagged value;
        assert(request->method == 0x71);
        rc = tagged_decode(request->data, request->len, &value);
        if (rc == SX_CODEC_OK) {
            rc = tagged_encode(&value, output, sizeof(output), &length);
            tagged_free(&value);
        }
    }
    assert(rc != SX_CODEC_BUFFER_TOO_SMALL);
    assert(sx_response_set(response, rc ? SX_ERROR : SX_RESPONSE,
            rc ? SX_RETURN_MALFORMED_MESSAGE : SX_RETURN_OK,
            rc ? NULL : output, rc ? 0 : length) == SX_OK);
}

int main(int argc, char **argv) {
    sx_app *app = NULL;
    const sx_service_id service = {0x1234,1,1,0};
    assert(argc == 3);
    assert(sx_app_connect((const uint8_t *)argv[1], strlen(argv[1]),
           (const uint8_t *)"composite-c", 11, (const uint8_t *)argv[2], strlen(argv[2]), &app) == SX_OK);
    for (unsigned method = 0x70; method <= 0x71; ++method)
        assert(sx_app_register_request_handler(app, service, method, echo, NULL) == SX_OK);
    assert(sx_app_offer_service(app, service) == SX_OK);
    puts("READY"); fflush(stdout);
    (void)getchar();
    assert(sx_app_deinit(app) == SX_OK);
    return 0;
}
