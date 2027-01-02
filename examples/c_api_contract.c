/* Public ABI contract: naming, typed responses, independent calls and watches. */
#include "someipx.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "c_example_helpers.h"
_Static_assert(sizeof(sx_result)==4,"sx_result ABI requires 32-bit enums");
_Static_assert(sizeof(sx_return_code)==4,"sx_return_code ABI requires 32-bit enums");
_Static_assert(sizeof(sx_response_kind)==4,"sx_response_kind ABI requires 32-bit enums");
_Static_assert(sizeof(sx_event_route)==4,"sx_event_route ABI requires 32-bit enums");
_Static_assert(sizeof(sx_unavailable_reason)==4,"sx_unavailable_reason ABI requires 32-bit enums");
_Static_assert(sizeof(((sx_app_result*)0)->error)==sizeof(sx_result),"single result space");
static atomic_int bad,ff_received,events,field_events,blocking_started,blocking_release;
static atomic_int block_biz_now,biz_blocked_started,biz_blocked_release,staged_ready,publish_done_ran,publish_after_close_ran;
static const uint8_t *staged_buf;
static size_t staged_len;
static void pause_ms(void){struct timespec t={0,1000000};nanosleep(&t,NULL);}
static void check(int ok,const char *why){if(!ok){fprintf(stderr,"C API contract failure: %s\n",why);exit(3);}}
static void await_value(atomic_int *p,int value){for(int i=0;i<3000&&atomic_load(p)<value;i++)pause_ms();check(atomic_load(p)>=value,"callback reached expected count");}
static sx_app *client;
static void noop_result(void *u,const sx_app_result *r){(void)u;(void)r;}
static void publish_completed(void *u,sx_result r){(void)r;atomic_fetch_add((atomic_int*)u,1);}
static void block_biz_wait(void){
 atomic_fetch_add(&biz_blocked_started,1);
 for(int i=0;i<5000&&!atomic_load(&biz_blocked_release);i++)pause_ms();
 if(!atomic_load(&biz_blocked_release))atomic_store(&bad,1);
}
static void block_biz_request(void *u,const sx_app_request *r,sx_response *response){
 (void)u;
 if(r->method==1&&staged_buf){
  if(sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,staged_buf,staged_len)!=SX_OK)atomic_store(&bad,1);
  atomic_store(&staged_ready,1);
  block_biz_wait();
  return;
 }
 block_biz_wait();
 if(r->method!=4){uint8_t value=1;sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,&value,1);}
}
static void block_biz_event(void *u,const sx_event_notification *e){
 (void)u;(void)e;if(atomic_load(&block_biz_now))block_biz_wait();
}
typedef struct {
 sx_app *app; sx_service_token *token; int threads;
 atomic_int ready,go,ok_count,invalid_count,other_count;
} release_race;
static void *release_worker(void *ctx){
 release_race *r=ctx;
 atomic_fetch_add(&r->ready,1);
 while(!atomic_load(&r->go)){}
 int32_t rc=sx_app_release_service(r->app,r->token);
 if(rc==SX_OK)atomic_fetch_add(&r->ok_count,1);
 else if(rc==SX_INVALID_ARGUMENT)atomic_fetch_add(&r->invalid_count,1);
 else atomic_fetch_add(&r->other_count,1);
 return NULL;
}
typedef struct {
 sx_app *app; sx_service_token *token;
 atomic_int ready,go,rc,ev_rc;
} path_race;
static void *path_worker(void *ctx){
 path_race *p=ctx;
 atomic_fetch_add(&p->ready,1);
 while(!atomic_load(&p->go)){}
 sx_method_path_status st={0};
 sx_event_path_status ev_st={0};
 atomic_store(&p->rc,sx_app_method_path(p->app,p->token,1,&st));
 atomic_store(&p->ev_rc,sx_app_event_path(p->app,p->token,32769,&ev_st));
 return NULL;
}
static void test_concurrent_token_release(sx_app *app,sx_service_match query){
 for(int iter=0;iter<8;iter++){
  sx_service_token *grant=NULL,*retained=NULL;
  check(sx_app_resolve_service(app,query,1000,&grant)==SX_OK,"resolve for double-release race");
  check(sx_app_retain_service_token(app,grant,&retained)==SX_OK,"retain for double-release race");
  sx_service_token *targets[2]={retained,grant};
  for(int k=0;k<2;k++){
   release_race race={.app=app,.token=targets[k],.threads=4};
   pthread_t th[4];
   for(int i=0;i<4;i++)check(!pthread_create(&th[i],NULL,release_worker,&race),"spawn release racer");
   while(atomic_load(&race.ready)<4)pause_ms();
   atomic_store(&race.go,1);
   for(int i=0;i<4;i++)pthread_join(th[i],NULL);
   check(atomic_load(&race.ok_count)==1&&atomic_load(&race.invalid_count)==3&&atomic_load(&race.other_count)==0,
         "exactly one concurrent release wins");
  }
  sx_service_token *use_tok=NULL;
  check(sx_app_resolve_service(app,query,1000,&use_tok)==SX_OK,"resolve for release/use race");
  release_race rel={.app=app,.token=use_tok,.threads=1};
  path_race use={.app=app,.token=use_tok};
  pthread_t t_rel,t_use;
  check(!pthread_create(&t_rel,NULL,release_worker,&rel),"spawn release thread");
  check(!pthread_create(&t_use,NULL,path_worker,&use),"spawn use thread");
  while(atomic_load(&rel.ready)<1||atomic_load(&use.ready)<1)pause_ms();
  atomic_store(&rel.go,1);atomic_store(&use.go,1);
  pthread_join(t_rel,NULL);pthread_join(t_use,NULL);
  check(atomic_load(&rel.ok_count)==1,"release succeeded in release/use race");
  int32_t use_rc=atomic_load(&use.rc);
  int32_t ev_rc=atomic_load(&use.ev_rc);
  check(use_rc==SX_OK||use_rc==SX_INVALID_ARGUMENT,"concurrent method_path safely observed live or removed token");
  check(ev_rc==SX_OK||ev_rc==SX_INVALID_ARGUMENT,"concurrent event_path safely observed live or removed token");
 }
}
typedef struct {sx_deferred_response *response; uint8_t value; sx_response_kind kind;} delayed_reply;
static void *complete_delayed(void *context){
 delayed_reply *reply=context;
 if(sx_deferred_response_complete(reply->response,SX_ERROR,SX_RETURN_OK,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
 if(sx_deferred_response_complete(reply->response,reply->kind,SX_RETURN_TIMEOUT,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
 if(sx_deferred_response_complete(reply->response,reply->kind,(sx_return_code)0x55,&reply->value,1)!=SX_OK)atomic_store(&bad,1);
 if(sx_deferred_response_release(reply->response)!=SX_OK)atomic_store(&bad,1);
 free(reply);return NULL;
}
static void raw_kinds(unsigned short port){
 int fd=socket(AF_INET,SOCK_DGRAM,0);check(fd>=0,"independent UDP peer");struct timeval timeout={3,0};check(!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)),"UDP deadline");
 struct sockaddr_in target={0};target.sin_family=AF_INET;target.sin_port=htons(port);target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 for(unsigned mode=0;mode<5;mode++){
  uint8_t request[17]={0x12,0x34,0,1,0,0,0,9,0x56,0x78,0,(uint8_t)(mode+1),1,1,0,0,(uint8_t)(0xe0+mode)},response[256];
  check(sendto(fd,request,sizeof(request),0,(struct sockaddr*)&target,sizeof(target))==(ssize_t)sizeof(request),"raw request");
  ssize_t size=recv(fd,response,sizeof(response),0);check(size==(mode==4?16:17),"raw response length");check(!memcmp(request+8,response+8,4),"raw Request ID");
  check(response[14]==(mode==4||mode%2==1?0x80:0x81),"raw Response/Error kind independent of code");
  check(response[15]==(mode==4?1:0x55),"raw return code");if(mode!=4)check(response[16]==0xe0+mode,"raw result/error details");
 }
 close(fd);
}
static void any_request(void *u,const sx_app_request *r,sx_response *response){
 (void)u;if(r->service.minor!=42)atomic_store(&bad,1);
 if(r->method==4){sx_deferred_response *owned=(void*)1;if(sx_response_defer(response,&owned)!=SX_INVALID_MESSAGE||owned!=NULL)atomic_store(&bad,1);atomic_fetch_add(&ff_received,1);return;}
 if(r->len&&r->data[0]==0xe4)return; /* unanswered -> ordinary NotOk */
 if(r->len&&(r->data[0]==0xe2||r->data[0]==0xe3)){
  delayed_reply *reply=malloc(sizeof(*reply));if(!reply){atomic_store(&bad,1);return;}
  reply->value=r->data[0];reply->kind=r->data[0]==0xe2?SX_ERROR:SX_RESPONSE;
  if(sx_response_defer(response,&reply->response)){free(reply);atomic_store(&bad,1);return;}
  pthread_t thread;if(pthread_create(&thread,NULL,complete_delayed,reply))atomic_store(&bad,1);else pthread_detach(thread);return;
 }
 if(r->len&&(r->data[0]==0xe0||r->data[0]==0xe1)){
  if(sx_response_set(response,(sx_response_kind)2,SX_RETURN_OK,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
  if(sx_response_set(response,SX_ERROR,SX_RETURN_OK,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
  if(sx_response_set(response,SX_ERROR,(sx_return_code)256,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
  if(sx_response_set(response,SX_ERROR,SX_RETURN_NOT_REACHABLE,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
  if(sx_response_set(response,SX_ERROR,SX_RETURN_TIMEOUT,NULL,0)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
  if(sx_response_set(response,r->data[0]==0xe0?SX_ERROR:SX_RESPONSE,(sx_return_code)0x55,r->data,r->len)!=SX_OK)atomic_store(&bad,1);
 }else{uint8_t value=20;if(sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,&value,1)!=SX_OK)atomic_store(&bad,1);}
}
static void exact_request(void *u,const sx_app_request *r,sx_response *response){(void)u;(void)r;uint8_t value=21;if(sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,&value,1))atomic_store(&bad,1);}
static void setter(void *u,const sx_app_request *r,sx_response *response){(void)u;if(atomic_load(&block_biz_now))block_biz_wait();if(sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,r->data,r->len))atomic_store(&bad,1);}
typedef struct { atomic_int count; uint64_t context; sx_return_code code; int value; sx_response_kind response_kind; } result_state;
static void result(void *u,const sx_app_result *r){
 result_state *state=u;
 if(r->kind!=SX_RESULT_RESPONSE||r->error!=SX_OK||r->return_code!=state->code||r->response_kind!=state->response_kind||r->context!=state->context||r->len!=1||r->data[0]!=state->value)atomic_store(&bad,1);
 atomic_fetch_add(&state->count,1);
}
static void blocked_result(void *u,const sx_app_result *r){(void)u;(void)r;atomic_store(&blocking_started,1);for(int i=0;i<3000&&!atomic_load(&blocking_release);i++)pause_ms();if(!atomic_load(&blocking_release))atomic_store(&bad,1);}
static void event(void *u,const sx_event_notification *e){(void)u;if(e->service.minor!=42||e->len!=1||e->data[0]!=8)atomic_store(&bad,1);atomic_fetch_add(&events,1);}
static void field_event(void *u,const sx_event_notification *e){(void)u;if(e->service.minor!=42||e->event!=32770||e->len!=1)atomic_store(&bad,1);atomic_fetch_add(&field_events,1);}
typedef struct { atomic_int available; _Atomic(sx_service_token*) token; } watch_state;
static void availability(void *u,const sx_service_availability *notice){
 watch_state *state=u;
 if(notice->kind==SX_SERVICE_FAILED){atomic_store(&bad,1);return;}
 if(notice->kind!=SX_SERVICE_AVAILABLE)return;
 sx_service_token *owned=NULL;
 if(notice->service.minor!=42||sx_app_retain_service_token(client,notice->token,&owned))atomic_store(&bad,1);
 atomic_store(&state->token,owned);atomic_fetch_add(&state->available,1);
}
static char *read_config(const char *path,size_t *len){FILE *f=fopen(path,"rb");check(f!=NULL,"open config");fseek(f,0,SEEK_END);long n=ftell(f);rewind(f);check(n>=0,"config size");char *text=malloc((size_t)n+1);check(text!=NULL,"config allocation");check(fread(text,1,(size_t)n,f)==(size_t)n,"config read");fclose(f);*len=(size_t)n;return text;}
int main(int argc,char **argv){
 if(argc!=3)return 2;
 size_t len;char *config=read_config(argv[2],&len);sx_app *provider=NULL;
 char *port_setting=strstr(config,"udp_port");check(port_setting!=NULL,"configured UDP port");unsigned short raw_port=(unsigned short)strtoul(strchr(port_setting,'=')+1,NULL,10);
 check(sx_app_connect((const uint8_t*)argv[1],strlen(argv[1]),(const uint8_t*)"c-contract-provider",19,(const uint8_t*)config,len,&provider)==SX_OK,"connect provider");
 check(sx_app_connect((const uint8_t*)argv[1],strlen(argv[1]),(const uint8_t*)"c-contract-client",17,(const uint8_t*)config,len,&client)==SX_OK,"connect consumer");
 int32_t connected=0;check(sx_app_is_connected(client,&connected)==SX_OK&&connected==1,"query returns status and writes boolean");
 check(sx_app_is_connected(client,NULL)==SX_INVALID_ARGUMENT,"query requires output");connected=7;check(sx_app_is_connected(NULL,&connected)==SX_INVALID_ARGUMENT&&connected==0,"query failure clears output");
 sx_service_id service={4660,1,1,42},wrong_minor={4660,1,1,0};
 check(sx_app_register_request_handler(provider,wrong_minor,SX_METHOD_ANY,any_request,NULL)==SX_NOT_OWNER,"minor is part of exact service identity");
 check(sx_app_register_request_handler(provider,service,SX_METHOD_ANY+1,any_request,NULL)==SX_INVALID_ARGUMENT,"invalid selector rejected");
 for(unsigned i=0;i<4;i++){uint32_t reserved[]={0,32767,32768,65535};check(sx_app_register_request_handler(provider,service,reserved[i],any_request,NULL)==SX_INVALID_ARGUMENT,"reserved Method selector rejected");}
 check(sx_app_register_request_handler(provider,service,SX_METHOD_ANY,any_request,NULL)==SX_OK,"register catch-all");
 check(sx_app_register_request_handler(provider,service,1,exact_request,NULL)==SX_OK,"exact overrides catch-all");
 sx_field_accessors field={1,1,1,2,3,32770};uint8_t initial=42;
 for(unsigned i=0;i<4;i++){uint16_t reserved[]={0,32767,32768,65535};sx_field_accessors invalid=field;invalid.getter=reserved[i];check(sx_app_register_field(provider,service,invalid,1,&initial,1,setter,NULL)==SX_INVALID_CONFIG,"reserved Field accessor rejected");check(sx_app_publish_event(provider,service,reserved[i],NULL,0,NULL,NULL)==SX_INVALID_CONFIG,"reserved Event rejected before publication");}
 check(sx_app_register_field(provider,service,field,1,&initial,1,setter,NULL)==SX_OK,"catch-all does not own Field accessors");
 sx_service_match query=probe_match(service);query.instance_is_any=SX_INSTANCE_ANY;query.minor_match=SX_MINOR_AT_LEAST;
 query.domain=(const uint8_t*)"local";query.domain_len=5;
 sx_watch_id first=0,second=0;watch_state one={0},two={0};
 check(sx_app_watch_service(client,query,availability,&one,&first)==SX_OK,"watch first");
 check(sx_app_watch_service(client,query,availability,&two,&second)==SX_OK&&first!=second,"watch same match twice");
 sx_service_match invalid=query;invalid.instance_is_any=2;sx_watch_id rejected=99;
 check(sx_app_watch_service(client,invalid,availability,&one,&rejected)==SX_INVALID_ARGUMENT&&rejected==0,"invalid matcher clears watch output");
 check(sx_app_offer_service(provider,service)==SX_OK,"offer");await_value(&one.available,1);await_value(&two.available,1);
 sx_service_token *t1=atomic_load(&one.token),*t2=atomic_load(&two.token);
 sx_event_path_status ev_path={.route=99,.reason=99};
 check(sx_app_event_path(client,t2,32769,NULL)==SX_INVALID_ARGUMENT,"event_path requires output");
 check(sx_app_event_path(NULL,t2,32769,&ev_path)==SX_INVALID_ARGUMENT&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_APP_CLOSED,"event_path null app clears output");
 check(sx_app_event_path(provider,t2,32769,&ev_path)==SX_INVALID_ARGUMENT&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_APP_CLOSED,"event_path rejects foreign token handle");
 check(sx_app_event_path(client,t2,1,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_INVALID_EVENT,"event_path rejects non-event ID");
 check(sx_app_event_path(client,t2,32769,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_NOT_SUBSCRIBED,"event_path reports not subscribed before subscribe");
 check(probe_subscribe(client,t2,32769,event,NULL,1000)==SX_OK,"submit then wait subscription");
 check(sx_app_event_path(client,t2,32769,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_CENTRALIZED&&ev_path.reason==SX_UNAVAILABLE_NONE,"event_path starts centralized before provider event registration");
 check(probe_subscribe(client,t2,32770,field_event,NULL,1000)==SX_OK,"subscribe Field notifier");
 await_value(&field_events,1);
 check(sx_app_event_path(client,t2,32770,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_CENTRALIZED&&ev_path.reason==SX_UNAVAILABLE_NONE,"Field notifier subscription reports centralized");
 check(sx_app_stop_watch_service(provider,first)==SX_STALE_HANDLE,"watch is app-owned");
 check(sx_app_stop_watch_service(client,first)==SX_OK,"stop one observer");
 check(sx_app_event_path(client,t1,32769,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_TOKEN_RELEASED,"stopped observer token reports released in event_path");
 check(sx_app_stop_watch_service(client,first)==SX_STALE_HANDLE,"stopped watch handle rejected");
 result_state stale={.context=7,.code=SX_RETURN_OK,.value=21};uint64_t id=99;
 check(sx_app_call_with(client,t1,1,NULL,0,1000,7,result,&stale,&id)==SX_STALE_HANDLE&&id==0,"stopped token rejected without completion");
 check(sx_app_release_service(client,t1)==SX_OK,"release stale retained wrapper");
 result_state exact={.code=SX_RETURN_OK,.value=21};
 check(sx_app_call(client,t2,1,NULL,0,1000,result,&exact,&id)==SX_OK&&id!=0,"RR call carries completion");await_value(&exact.count,1);
 check(sx_app_unregister_request_handler(provider,service,1)==SX_OK,"remove exact restores catch-all");
 result_state fallback={.context=1234,.code=SX_RETURN_OK,.value=20};
 check(sx_app_call_with(client,t2,1,NULL,0,1000,1234,result,&fallback,&id)==SX_OK,"per-call context");await_value(&fallback.count,1);
 uint8_t error_payload=0xe0;result_state remote_error={.context=8,.code=(sx_return_code)0x55,.value=0xe0,.response_kind=SX_ERROR};
 check(sx_app_call_with(client,t2,1,&error_payload,1,1000,8,result,&remote_error,&id)==SX_OK,"submit remote error");await_value(&remote_error.count,1);
 raw_kinds(raw_port);
 uint8_t application_error_payload=0xe1;result_state application_error={.context=9,.code=(sx_return_code)0x55,.value=0xe1,.response_kind=SX_RESPONSE};
 check(sx_app_call_with(client,t2,1,&application_error_payload,1,1000,9,result,&application_error,&id)==SX_OK,"nonzero ordinary response");await_value(&application_error.count,1);
 id=99;check(sx_app_call(client,t2,4,NULL,0,1000,result,&exact,&id)==SX_INVALID_MESSAGE&&id==0,"call rejects FF");
 probe_completion post={0};check(sx_app_post(client,t2,4,NULL,0,1000,probe_completed,&post,&id)==SX_OK,"FF post");check(probe_wait(&post)==SX_OK,"post local completion");await_value(&ff_received,1);
 check(sx_app_post(client,t2,4,NULL,0,1000,NULL,NULL,&id)==SX_OK,"FF post without completion");await_value(&ff_received,2);
 id=99;check(sx_app_post(client,t2,1,NULL,0,1000,NULL,NULL,&id)==SX_INVALID_MESSAGE&&id==0,"post rejects RR");
 id=99;check(sx_app_call_with(client,t2,1,NULL,0,1000,0,NULL,NULL,&id)==SX_INVALID_MESSAGE&&id==0,"call requires a completion or explicit streaming registration");
 result_state stream={.context=777,.code=SX_RETURN_OK,.value=20};
 check(sx_app_register_method_result_handler(client,t2,1,result,&stream)==SX_OK,"optional shared result handler");
 check(sx_app_call_with(client,t2,1,NULL,0,1000,777,NULL,NULL,&id)==SX_OK,"explicit streaming mode");await_value(&stream.count,1);
 result_state override={.context=991,.code=SX_RETURN_OK,.value=20};
 check(sx_app_call_with(client,t2,1,NULL,0,1000,991,result,&override,&id)==SX_OK,"per-call callback overrides shared handler");await_value(&override.count,1);
 check(atomic_load(&stream.count)==1,"shared handler did not intercept per-call completion");
 int unregister_result=SX_CONFLICT;for(int i=0;i<1000&&unregister_result==SX_CONFLICT;i++){unregister_result=sx_app_unregister_method_result_handler(client,t2,1);if(unregister_result==SX_CONFLICT)pause_ms();}
 check(unregister_result==SX_OK,"unregister optional stream after delivery");
 uint8_t sample=8;check(sx_app_publish_event(provider,service,32769,&sample,1,NULL,NULL)==SX_OK,"publish without completion");await_value(&events,1);
 for(int i=0;i<2000;i++){check(sx_app_event_path(client,t2,32769,&ev_path)==SX_OK,"poll direct event_path");if(ev_path.route==SX_ROUTE_DIRECT_ONLINE)break;pause_ms();}
 check(ev_path.route==SX_ROUTE_DIRECT_ONLINE&&ev_path.reason==SX_UNAVAILABLE_NONE,"ordinary subscribed event upgrades to direct online");
 check(sx_app_publish_event(provider,service,32769,&sample,1,NULL,NULL)==SX_OK,"publish over direct event path");await_value(&events,2);
 check(sx_app_publish_field(provider,service,field,&sample,1,NULL,NULL)==SX_OK,"Field publish without completion");await_value(&field_events,2);
 check(sx_app_event_path(client,t2,32770,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_CENTRALIZED&&ev_path.reason==SX_UNAVAILABLE_NONE,"Field notifier stays centralized alongside direct event");
 check(sx_app_unsubscribe(client,t2,32769)==SX_OK,"unsubscribe direct event");
 check(sx_app_event_path(client,t2,32769,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_NOT_SUBSCRIBED,"unsubscribed event immediately reports not subscribed");
 check(sx_app_unsubscribe(client,t2,32770)==SX_OK,"unsubscribe Field notifier");
 sx_service_token *grant=NULL;check(sx_app_resolve_service(client,query,1000,&grant)==SX_OK,"resolve with version/domain match");
 check(sx_app_release_service(client,grant)==SX_OK,"release independent grant");
 check(sx_app_stop_watch_service(client,second)==SX_OK,"stop remaining observer");
 check(sx_app_release_service(client,t2)==SX_OK,"release second wrapper");
 query.minor_match=SX_MINOR_EXACT;query.minor=0;grant=(void*)1;
 check(sx_app_resolve_service(client,query,20,&grant)==SX_TIMEOUT&&grant==NULL,"exact minor waits for a matching actual service");
 check(!atomic_load(&stale.count)&&atomic_load(&exact.count)==1,"rejected submits never invoke callbacks");
 /* Concurrent double-release and release/use hardening. */
 query.minor=42;test_concurrent_token_release(client,query);
 /* Shutdown timeout preserves the C object/context, then a retry drains it. */
 check(sx_app_resolve_service(client,query,1000,&grant)==SX_OK,"grant for shutdown test");
 check(sx_app_call(client,grant,1,NULL,0,1000,blocked_result,NULL,&id)==SX_OK,"accepted terminal callback");await_value(&blocking_started,1);
 check(sx_app_deinit(client)==SX_TIMEOUT,"deinit timeout retains object");
 connected=99;check(sx_app_is_connected(client,&connected)==SX_OK&&connected==0,"timed-out deinit object remains queryable");
 check(sx_app_event_path(client,grant,32769,&ev_path)==SX_OK&&ev_path.route==SX_ROUTE_UNAVAILABLE&&ev_path.reason==SX_UNAVAILABLE_APP_CLOSED,"closed app reports app_closed in event_path");
 atomic_store(&blocking_release,1);check(sx_app_deinit(client)==SX_OK,"deinit retry drains callback");
 /* Per-app staging budget isolation, non-blocking async publication while business workers block,
  * and deinit retry draining blocked business callbacks without leaking pending guards. */
 sx_app *second_client=NULL;
 check(sx_app_connect((const uint8_t*)argv[1],strlen(argv[1]),(const uint8_t*)"c-contract-second",17,(const uint8_t*)config,len,&second_client)==SX_OK,"connect second consumer");
 free(config);
 sx_service_token *second_grant=NULL,*self_grant=NULL;
 check(sx_app_resolve_service(second_client,query,1000,&second_grant)==SX_OK,"second consumer grant");
 check(sx_app_resolve_service(provider,query,1000,&self_grant)==SX_OK,"provider self grant");
 check(probe_subscribe(provider,self_grant,32769,block_biz_event,NULL,1000)==SX_OK,"provider self subscribe");
 size_t five_mib=5u*1024u*1024u;
 uint8_t *big_buf=calloc(1,five_mib);check(big_buf!=NULL,"allocate 5 MiB test buffer");
 staged_buf=big_buf;staged_len=five_mib;
 check(sx_app_register_request_handler(provider,service,1,block_biz_request,NULL)==SX_OK,"register blocking method 1");
 check(sx_app_register_request_handler(provider,service,4,block_biz_request,NULL)==SX_OK,"register blocking method 4");
 atomic_store(&block_biz_now,1);
 long ncpu=sysconf(_SC_NPROCESSORS_ONLN);
 int biz_workers=ncpu<2?2:(ncpu>4?4:(int)ncpu);
 uint8_t trigger=1;
 check(sx_app_call(second_client,second_grant,1,&trigger,1,2000,noop_result,NULL,&id)==SX_OK,"block biz worker 1");
 check(sx_app_post(second_client,second_grant,4,&trigger,1,2000,NULL,NULL,&id)==SX_OK,"block biz worker 2");
 check(sx_app_call(second_client,second_grant,3,&trigger,1,2000,noop_result,NULL,&id)==SX_OK,"block biz worker 3");
 check(sx_app_publish_event(provider,service,32769,&trigger,1,NULL,NULL)==SX_OK,"block biz worker 4");
 await_value(&staged_ready,1);
 await_value(&biz_blocked_started,biz_workers);
 /* Method 1 handler holds 5 MiB in provider's 8 MiB C input staging budget while blocked. */
 check(sx_app_publish_field(provider,service,field,big_buf,five_mib,NULL,NULL)==SX_RESOURCE_EXHAUSTED,
       "provider 5 MiB field publish exhausts provider staging budget");
 check(sx_app_post(second_client,second_grant,4,big_buf,five_mib,2000,NULL,NULL,&id)==SX_OK,
       "second app staging budget is independent of provider");
 /* Publications execute on pools.io and complete on pools.results even while business workers block. */
 check(sx_app_publish_event(provider,service,32769,&trigger,1,publish_completed,&publish_done_ran)==SX_OK,
       "provider small publish completes while business workers block");
 await_value(&publish_done_ran,1);
 /* First deinit closes SDK pools/session while business workers still block. */
 check(sx_app_deinit(provider)==SX_TIMEOUT,"provider deinit times out while business callbacks block");
 check(sx_app_publish_event(provider,service,32769,&trigger,1,publish_completed,&publish_after_close_ran)!=SX_OK,
       "publish after deinit close is rejected without retaining pending guard");
 atomic_store(&biz_blocked_release,1);
 check(sx_app_deinit(provider)==SX_OK,"provider deinit succeeds after blocked business callbacks release");
 free(big_buf);
 check(atomic_load(&publish_after_close_ran)==0,"rejected publish completion is not invoked after deinit");
 check(sx_app_deinit(second_client)==SX_OK,"close second consumer");
 check(!atomic_load(&bad),"typed callback contracts");puts("C unified API enums/minor/wildcards/Any/per-call/RR/FF/multi-watch/optional-completion/deinit retry/token safety/staging isolation passed");return 0;
}
