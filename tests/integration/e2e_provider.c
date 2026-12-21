/* Public C99 provider: callback data contains only the serialized value. */
#include "someipx.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void echo(void *user,const sx_app_request *r,sx_response *out) {
    (void)user;
    assert(r->e2e.profile==SX_E2E_OK);
    assert(r->e2e.state==SX_SM_INIT || r->e2e.state==SX_SM_VALID);
    int failed=r->len==5 && memcmp(r->data,"error",5)==0;
    assert(sx_response_set(out,failed?SX_ERROR:SX_RESPONSE,failed?SX_RETURN_NOT_OK:SX_RETURN_OK,r->data,r->len)==SX_OK);
}
static void one_way(void *user, const sx_app_request *r, sx_response *out) {
    (void)user; (void)out;
    assert(r->e2e.profile == SX_E2E_OK && r->len == 1 && r->data[0] == 42);
    puts("FF 42"); fflush(stdout);
}
int main(int argc,char **argv) {
    assert(argc==3);
    sx_app *app=NULL;const char *cfg=argv[2];
    assert(sx_app_connect((const uint8_t*)argv[1],strlen(argv[1]),(const uint8_t*)"provider",8,
           (const uint8_t*)cfg,strlen(cfg),&app)==SX_OK);
    sx_service_id s={4660,1,1,0};sx_field_accessors f={1,1,1,3,4,0x8001};uint8_t initial=19;
    for(unsigned m=1;m<=2;m++) assert(sx_app_register_request_handler(app,s,m,echo,NULL)==SX_OK);
    assert(sx_app_register_request_handler(app,s,5,one_way,NULL)==SX_OK);
    assert(sx_app_register_field(app,s,f,1,&initial,1,echo,NULL)==SX_OK);
    assert(sx_app_offer_service(app,s)==SX_OK);puts("READY");fflush(stdout);(void)getchar();
    assert(sx_app_deinit(app)==SX_OK);return 0;
}
