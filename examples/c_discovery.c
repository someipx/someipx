/* Primary C startup flow: register discovery callbacks while providers are offline.
   Available directly starts a nonwaiting event subscription; no startup wait loop. */
#include "someipx.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "c_example_helpers.h"
static atomic_int failed;
typedef struct { sx_app *app; sx_service_id service; atomic_int available,unavailable,active,events,results; _Atomic(sx_service_token*) saved; } observed;
static void pause_ms(long n){struct timespec t={n/1000,(n%1000)*1000000};nanosleep(&t,NULL);}
static void check(int yes,const char *why){if(!yes){fprintf(stderr,"C discovery failure: %s\n",why);exit(3);}}
static void await_count(atomic_int *value,int count,const char *why){for(int i=0;i<3000&&atomic_load(value)<count;i++)pause_ms(1);check(atomic_load(value)>=count&&!atomic_load(&failed),why);}
static void result(void *user,const sx_app_result *r){observed *o=user;if(r->kind!=SX_RESULT_RESPONSE||r->return_code||r->len!=1||r->data[0]!=7)atomic_store(&failed,1);atomic_fetch_add(&o->results,1);}
static void event(void *user,const sx_event_notification *e){observed *o=user;if(e->service.service_id!=o->service.service_id||e->event!=32769||e->len!=1||e->data[0]!=8)atomic_store(&failed,1);atomic_fetch_add(&o->events,1);}
static void state(void *user,const sx_subscription_status *s){observed *o=user;if(s->kind==1)atomic_store(&failed,1);if(s->kind==0&&s->state==SX_SUB_ACTIVE)atomic_fetch_add(&o->active,1);}
static void availability(void *user,const sx_service_availability *s){
 observed *o=user;
 if(s->kind==SX_SERVICE_AVAILABLE){
  /* token is borrowed only here. No retain is needed for the normal flow. */
  uint8_t payload=7;uint64_t request=0;
  /* Optional ownership assertions for this probe, not required by the basic flow. */
  sx_service_token *retained=NULL;
  if(sx_app_retain_service_token(o->app,s->token,&retained)!=0||sx_app_release_service(o->app,retained)!=0)atomic_store(&failed,1);
  if(o->service.service_id==4660&&atomic_load(&o->available)==0){
   retained=NULL;if(sx_app_retain_service_token(o->app,s->token,&retained)!=0)atomic_store(&failed,1);atomic_store(&o->saved,retained);
  }
  /* Releasing a retained wrapper above must not revoke this automatic grant. */
  if(!s->token||sx_app_subscribe(o->app,s->token,32769,event,state,o)!=0)atomic_store(&failed,1);
  if(sx_app_call_with(o->app,s->token,1,&payload,1,1000,0,result,o,&request)!=0)atomic_store(&failed,1);
  atomic_fetch_add(&o->available,1);
 }else if(s->kind==SX_SERVICE_UNAVAILABLE){atomic_fetch_add(&o->unavailable,1);}
 else atomic_store(&failed,1);
}
static void request(void *user,const sx_app_request *r,sx_response *response){(void)user;if(sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,r->data,r->len)!=0)atomic_store(&failed,1);}
static char *read_file(const char *path,size_t *len){FILE *f=fopen(path,"rb");check(f!=NULL,"config open");fseek(f,0,SEEK_END);long n=ftell(f);rewind(f);check(n>=0,"config size");char *p=malloc((size_t)n+1);check(p!=NULL,"config allocation");check(fread(p,1,(size_t)n,f)==(size_t)n,"config read");fclose(f);*len=(size_t)n;return p;}
int main(int argc,char **argv){
 if(argc!=3)return 2;
 size_t len;char *config=read_file(argv[2],&len);sx_app *consumer=NULL,*provider=NULL;
 check(sx_app_connect((uint8_t*)argv[1],strlen(argv[1]),(uint8_t*)"c-watch-client",14,(uint8_t*)config,len,&consumer)==0,"consumer init before provider");
 sx_watch_id first_watch=0,second_watch=0;
 observed one={.app=consumer,.service={4660,1,1,0}},two={.app=consumer,.service={4661,1,1,0}};
 struct timespec before,after;clock_gettime(CLOCK_MONOTONIC,&before);
 check(sx_app_watch_service(consumer,probe_match(one.service),availability,&one,&first_watch)==0,"register first continuous find");
 check(sx_app_watch_service(consumer,probe_match(two.service),availability,&two,&second_watch)==0,"register independent second find");
 clock_gettime(CLOCK_MONOTONIC,&after);double elapsed=(after.tv_sec-before.tv_sec)*1000.0+(after.tv_nsec-before.tv_nsec)/1e6;
 check(elapsed<250,"find returns without waiting for either provider");pause_ms(50);
 check(!atomic_load(&one.available)&&!atomic_load(&two.available),"startup remains live while both services offline");
 check(sx_app_connect((uint8_t*)argv[1],strlen(argv[1]),(uint8_t*)"c-watch-server",14,(uint8_t*)config,len,&provider)==0,"provider starts later");free(config);
 check(sx_app_register_request_handler(provider,one.service,1,request,NULL)==0,"first provider handler");
 check(sx_app_register_request_handler(provider,two.service,1,request,NULL)==0,"second provider handler");
 check(sx_app_offer_service(provider,one.service)==0,"first offer");await_count(&one.available,1,"first available");await_count(&one.active,1,"first subscription active");await_count(&one.results,1,"first callback request");
 check(!atomic_load(&two.available),"offline second service does not block first");uint8_t value=8;
 check(probe_publish_event(provider,one.service,32769,&value,1)==0,"first event");await_count(&one.events,1,"first event callback");
 check(sx_app_offer_service(provider,two.service)==0,"second offer");await_count(&two.available,1,"second available");await_count(&two.active,1,"second subscription active");await_count(&two.results,1,"second callback request");
 int unavailable_before=atomic_load(&one.unavailable);
 check(sx_app_stop_offer_service(provider,one.service)==0,"first withdrawal");await_count(&one.unavailable,unavailable_before+1,"withdrawal callback");
 sx_service_token *old=atomic_exchange(&one.saved,NULL);uint64_t rejected_id=0;
 check(old!=NULL&&sx_app_call_with(consumer,old,1,&value,1,1000,0,result,&one,&rejected_id)==SX_STALE_HANDLE,"retained old epoch token becomes stale");
 check(sx_app_release_service(consumer,old)==0,"stale retained wrapper can be freed locally");
 check(probe_publish_event(provider,two.service,32769,&value,1)==0,"second remains usable");await_count(&two.events,1,"second event while first offline");
 check(sx_app_offer_service(provider,one.service)==0,"first reoffer");await_count(&one.available,2,"fresh available token after recovery");await_count(&one.active,2,"recovery subscribes from callback");await_count(&one.results,2,"recovery callback request");
 check(probe_publish_event(provider,one.service,32769,&value,1)==0,"recovered event");await_count(&one.events,2,"recovered event callback");
 check(sx_app_stop_watch_service(consumer,first_watch)==0,"stop first watch");int stopped=atomic_load(&one.available);
 check(sx_app_stop_offer_service(provider,one.service)==0,"withdraw stopped watch");check(sx_app_offer_service(provider,one.service)==0,"reoffer stopped watch");pause_ms(200);
 check(atomic_load(&one.available)==stopped,"stopped find receives no new availability");
 check(probe_publish_event(provider,two.service,32769,&value,1)==0,"second survives stop first find");await_count(&two.events,2,"independent watch remains active");
 check(sx_app_stop_watch_service(consumer,second_watch)==0,"stop second watch");check(sx_app_deinit(consumer)==0,"consumer deinit");
 check(sx_app_stop_offer_service(provider,one.service)==0,"final first stop");check(sx_app_stop_offer_service(provider,two.service)==0,"final second stop");check(sx_app_deinit(provider)==0,"provider deinit");check(!atomic_load(&failed),"callback invariants");
 puts("C continuous discovery offline startup/two services/callback subscribe/reoffer/stop passed");return 0;
}
