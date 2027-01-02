#ifndef SX_C_EXAMPLE_HELPERS_H
#define SX_C_EXAMPLE_HELPERS_H
/* Test-only explicit waits around the production nonwaiting entry points. */
#include "someipx.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>
static inline sx_service_match probe_match(sx_service_id s) {
 sx_service_match q={.service_id=s.service_id,.instance_id=s.instance_id,
 .major=s.major,.instance_is_any=SX_INSTANCE_EXACT,.minor_match=SX_MINOR_EXACT,.minor=s.minor};return q;
}
static inline int probe_connected(sx_app *a) {
 int32_t connected=0;int result=sx_app_is_connected(a,&connected);return result==SX_OK?connected:result;
}
typedef struct { atomic_int done; sx_result result; } probe_completion;
static inline void probe_completed(void *user,sx_result result) {
 probe_completion *p=user;p->result=result;atomic_store(&p->done,1);
}
static inline int probe_wait(probe_completion *p) {
 struct timespec delay={0,1000000};
 /* If this test fails, exit rather than return a dangling callback context. */
 for(int i=0;i<5000&&!atomic_load(&p->done);i++)nanosleep(&delay,NULL);
 if(!atomic_load(&p->done))abort();
 return p->result;
}
static inline int probe_publish_event(sx_app *a,sx_service_id s,uint16_t event,const uint8_t *data,size_t len) {
 probe_completion p={0};int result=sx_app_publish_event(a,s,event,data,len,probe_completed,&p);return result?result:probe_wait(&p);
}
static inline int probe_publish_field(sx_app *a,sx_service_id s,sx_field_accessors f,const uint8_t *data,size_t len) {
 probe_completion p={0};int result=sx_app_publish_field(a,s,f,data,len,probe_completed,&p);return result?result:probe_wait(&p);
}
static inline void probe_state(void *user,const sx_subscription_status *state) {(void)user;(void)state;}
static inline int probe_subscribe(sx_app *a,sx_service_token *t,uint16_t event,sx_event_handler handler,void *user,uint64_t timeout) {
 int result=sx_app_subscribe(a,t,event,handler,probe_state,user);
 return result?result:sx_app_subscribe_wait_active(a,t,event,timeout);
}
#endif
