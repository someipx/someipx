#define _POSIX_C_SOURCE 200809L
/* Typed C Application integration probe. No JSON commands or protocol handlers. */
#include "someipx.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/wait.h>
#include <spawn.h>
extern char **environ;
#include "c_example_helpers.h"
static sx_app *consumer;
static atomic_int release_slow,loss_observed;
static sx_service_token *second;
static atomic_int token_events[3];
static atomic_int ready[32],kind[32],code[32],first[32],event_count,ff_count,bad,reentrant;
static atomic_uint_fast64_t ids[32];
static void pause_ms(long ms){struct timespec ts={ms/1000,(ms%1000)*1000000};nanosleep(&ts,NULL);}
static void check(int ok,const char *what){if(!ok){fprintf(stderr,"C Application failure: %s\n",what);exit(3);}}
static pthread_t deferred_thread;
static atomic_int completions,diagnostic_running,release_diagnostic;
static _Atomic(sx_deferred_response*) diagnostic_deferred;
static void completed(void *user,sx_result status){(void)user;if(status)atomic_store(&bad,1);atomic_fetch_add(&completions,1);}
static void *complete_delayed(void *owned){
 sx_deferred_response *response=owned;uint8_t value=0xfd;pause_ms(20);
 if(sx_deferred_response_complete(response,SX_RESPONSE,SX_RETURN_NOT_REACHABLE,&value,1)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
 if(sx_deferred_response_complete(response,SX_RESPONSE,SX_RETURN_TIMEOUT,&value,1)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
 if(sx_deferred_response_complete(response,SX_RESPONSE,SX_RETURN_OK,&value,1)!=0)atomic_store(&bad,1);
 if(sx_deferred_response_complete(response,SX_RESPONSE,SX_RETURN_OK,&value,1)!=SX_STALE_HANDLE)atomic_store(&bad,1);
 if(sx_deferred_response_release(response)!=0)atomic_store(&bad,1);
 return NULL;
}
static void request(void *user,const sx_app_request *in,sx_response *response){
 if(in->context.origin_kind!=1||in->context.transport!=0||!in->context.trace_id||!in->context.daemon_boot||!in->context.deadline_unix_ms||!in->context.caller_len)atomic_store(&bad,1);
 if(in->method==1 && in->len && in->data[0]==0xfa){
  /* Emit a known ABI failure on this worker so the log test can identify it. */
  printf("blocked_callback_trace=%llu\n",(unsigned long long)in->context.trace_id);
  if(sx_app_is_connected(user,NULL)!=SX_INVALID_ARGUMENT)atomic_store(&bad,1);
  atomic_store(&diagnostic_running,1);
  for(int i=0;i<3000&&!atomic_load(&release_diagnostic);i++)pause_ms(1);
 }
 if(in->method==1 && in->len && in->data[0]==0xfb){
  sx_deferred_response *owned=NULL;
  if(sx_response_defer(response,&owned)!=SX_OK)atomic_store(&bad,1);
  atomic_store(&diagnostic_deferred,owned);return;
 }
 if((in->method==1||in->method==3)&&in->len&&in->data[0]==0xfd){
  sx_deferred_response *owned=NULL;if(sx_response_defer(response,&owned)!=0||pthread_create(&deferred_thread,NULL,complete_delayed,owned)!=0)atomic_store(&bad,1);return;
 }
 if(in->method==1&&in->len&&in->data[0]==0xfc){
  sx_service_id service={4660,1,1,0};sx_field_accessors field={1,1,1,2,3,32770};uint8_t value=81;
  if(sx_app_publish_event(user,service,32769,&value,1,completed,NULL)!=0)atomic_store(&bad,1);
  if(sx_app_publish_field(user,service,field,&value,1,completed,NULL)!=0)atomic_store(&bad,1);
 }
 if(in->method==4)atomic_fetch_add(&ff_count,1);
 if(in->len && in->data[0]==0xfe)pause_ms(200);
 if(sx_response_set(response,SX_RESPONSE,SX_RETURN_OK,in->data,in->len)!=0)atomic_store(&bad,1);
}
static void result(void *user,const sx_app_result *r){
 (void)user;unsigned slot=(unsigned)r->context;
 if(slot>=32){atomic_store(&bad,1);return;}
 atomic_store(&ids[slot],r->request_id);atomic_store(&kind[slot],r->kind);atomic_store(&code[slot],r->error);
 atomic_store(&first[slot],r->len?r->data[0]:-1);
 if(slot==10){if(r->kind!=SX_RESULT_RESPONSE||r->len!=1048576)atomic_store(&bad,1);else for(size_t i=0;i<r->len;i++)if(r->data[i]!=(uint8_t)((i*7+5)%251))atomic_store(&bad,1);}
 if(slot==1){uint64_t child=0;uint8_t data=23;
  if(sx_app_deinit(consumer)!=SX_CALLBACK_FORBIDDEN)atomic_store(&bad,1);
  if(sx_app_call_with(consumer,second,1,&data,1,1000,2,result,NULL,&child)!=0)atomic_store(&bad,1);
  atomic_store(&reentrant,1);
 }
 atomic_fetch_add(&ready[slot],1);
}
static void event(void *user,const sx_event_notification *e){atomic_fetch_add(&token_events[(uintptr_t)user],1);if(e->service.service_id!=4660||!e->len)atomic_store(&bad,1);atomic_fetch_add(&event_count,1);}
static void slow_event(void *user,const sx_event_notification *event){
 (void)user;(void)event;
 for(int i=0;i<5000&&!atomic_load(&release_slow);i++)pause_ms(1);
 if(!atomic_load(&release_slow))atomic_store(&bad,1);
}
static atomic_int drain_started,drain_release;
static void drain_event(void *user,const sx_event_notification *event){(void)user;(void)event;}
static void drain_state(void *user,const sx_subscription_status *status){
 (void)user;if(status->kind==0&&status->state==SX_SUB_ACTIVE){atomic_store(&drain_started,1);for(int i=0;i<5000&&!atomic_load(&drain_release);i++)pause_ms(1);if(!atomic_load(&drain_release))atomic_store(&bad,1);}
}
static void data_loss(void *user,uint64_t dropped){
 sx_app *app=(sx_app*)user;
 if(!dropped||probe_connected(app)!=0)atomic_store(&bad,1);
 atomic_store(&loss_observed,1);
}
static void wait_result(unsigned slot){for(int i=0;i<3000&&!atomic_load(&ready[slot]);i++)pause_ms(1);
 check(atomic_load(&ready[slot])==1,"one terminal callback");check(!atomic_load(&bad),"callback contract");}
static char *read_file(const char *path,size_t *len){FILE *f=fopen(path,"rb");check(f!=NULL,"open config");fseek(f,0,SEEK_END);long n=ftell(f);rewind(f);check(n>=0,"config size");char *data=malloc((size_t)n+1);check(data!=NULL,"allocate config");check(fread(data,1,(size_t)n,f)==(size_t)n,"read config");fclose(f);*len=(size_t)n;return data;}
static uint64_t send(sx_service_token *t,uint16_t method,uint8_t byte,uint64_t timeout,unsigned context){uint64_t id=0;check(sx_app_call_with(consumer,t,method,&byte,1,timeout,context,result,NULL,&id)==0&&id!=0,"nonwaiting submit");return id;}
/* Keep the deliberately stalled consumer in another process. Otherwise its
 * saturated shared callback pool can backpressure this process's publisher
 * before any further network notification can be generated. */
static int loss_consumer(const char *socket,const char *path,int ready_fd){
 size_t len;char *config=read_file(path,&len);sx_app *app=NULL;sx_service_token *token=NULL;sx_service_id service={4660,1,1,0};
 check(sx_app_connect((const uint8_t*)socket,strlen(socket),(const uint8_t*)"c-loss-child",12,(const uint8_t*)config,len,&app)==SX_OK,"loss consumer connect");free(config);
 check(sx_app_set_data_loss_handler(app,data_loss,app)==SX_OK,"loss callback registration");
 check(sx_app_resolve_service(app,probe_match(service),2000,&token)==SX_OK,"loss resolve");
 check(probe_subscribe(app,token,32769,slow_event,NULL,1000)==SX_OK,"loss subscribe");
 check(write(ready_fd,"R",1)==1,"loss readiness");close(ready_fd);
 for(int i=0;i<3000&&!atomic_load(&loss_observed);i++)pause_ms(1);
 check(atomic_load(&loss_observed)==1&&probe_connected(app)==0,"overload callback and disconnect");
 atomic_store(&release_slow,1);check(sx_app_deinit(app)==SX_OK,"loss bounded deinit");check(!atomic_load(&bad),"loss callback invariants");return 0;
}
int main(int argc,char **argv){
 if(argc==5&&strcmp(argv[3],"loss-consumer")==0){
  return loss_consumer(argv[1],argv[2],atoi(argv[4]));
 }
 if(argc!=3){fprintf(stderr,"usage: %s SOCKET CONFIG.toml\n",argv[0]);return 2;}
 size_t config_len;char *config=read_file(argv[2],&config_len);sx_app *provider=NULL;sx_service_id s={4660,1,1,0};sx_service_token *first_token=NULL;
 check(sx_app_connect((uint8_t*)argv[1],strlen(argv[1]),(uint8_t*)"c-app-provider",14,(uint8_t*)config,config_len,&provider)==0,"provider init");
 check(sx_app_connect((uint8_t*)argv[1],strlen(argv[1]),(uint8_t*)"c-app-consumer",14,(uint8_t*)config,config_len,&consumer)==0,"consumer init");free(config);check(probe_connected(provider)==1&&probe_connected(consumer)==1,"connection status");
 check(sx_app_register_request_handler(provider,s,1,request,provider)==0,"echo handler");
 check(sx_app_register_request_handler(provider,s,4,request,NULL)==0,"FF handler");
 sx_field_accessors field={1,1,1,2,3,32770};uint8_t initial=42;
 check(sx_app_register_field(provider,s,field,1,&initial,1,request,NULL)==0,"register field");
 check(sx_app_offer_service(provider,s)==0,"offer");
 check(sx_app_resolve_service(consumer,probe_match(s),2000,&first_token)==0,"find independent first token");
 check(sx_app_resolve_service(consumer,probe_match(s),2000,&second)==0,"find independent token");

 uint64_t ignored=0;check(sx_app_call_with(consumer,NULL,1,NULL,0,100,0,result,NULL,&ignored)==SX_INVALID_ARGUMENT,"required find token");
 check(sx_app_call_with(provider,first_token,1,NULL,0,100,0,result,NULL,&ignored)==SX_INVALID_ARGUMENT,"token owner check");
 check(sx_app_call_with(consumer,second,UINT16_MAX,NULL,0,100,0,result,NULL,&ignored)==SX_INVALID_CONFIG&&ignored==0,"reserved method rejected before IPC");
 uint64_t id=send(first_token,1,17,1000,1);wait_result(1);wait_result(2);
 check(atomic_load(&ids[1])==id&&atomic_load(&first[1])==17&&atomic_load(&first[2])==23&&atomic_load(&reentrant),"response/context/reentrancy");
 /* Same timeout on the caller, three distinct provider states in its default log. */
 send(second,1,0xfa,300,20);
 for(int i=0;i<2000&&!atomic_load(&diagnostic_running);i++)pause_ms(1);
 check(atomic_load(&diagnostic_running),"diagnostic callback entered");
 send(second,1,0x33,100,21); /* serialized behind the running handler */
 wait_result(20);wait_result(21);
 check(atomic_load(&code[20])==SX_TIMEOUT&&atomic_load(&code[21])==SX_TIMEOUT,"running and queued calls timed out");
 pause_ms(150);atomic_store(&release_diagnostic,1);
 send(second,1,0xfb,300,22);wait_result(22);
 check(atomic_load(&code[22])==SX_TIMEOUT && atomic_load(&diagnostic_deferred)!=NULL,"deferred call timed out");
 pause_ms(150);check(sx_deferred_response_release(atomic_load(&diagnostic_deferred))==SX_OK,"release late deferred response");
 send(first_token,4,9,1000,3);wait_result(3);check(atomic_load(&kind[3])==0,"FF Sent result");
 for(int i=0;i<1000&&!atomic_load(&ff_count);i++)pause_ms(1);
 check(atomic_load(&ff_count)==1,"FF provider invoked once");

 check(probe_subscribe(consumer,first_token,32769,event,(void*)1,1000)==0,"first token subscription");
 check(probe_subscribe(consumer,second,32769,event,(void*)2,1000)==0,"subscribe event");
 check(probe_subscribe(consumer,second,32770,event,(void*)2,1000)==0,"subscribe field");
 uint8_t value=51;check(probe_publish_event(provider,s,32769,&value,1)==0,"send event");
 check(probe_publish_field(provider,s,field,&value,1)==0,"update field");
 for(int i=0;i<1000&&atomic_load(&event_count)<2;i++)pause_ms(1);
 check(atomic_load(&event_count)>=2,"event callbacks");
 check(sx_app_call_with(consumer,second,2,NULL,0,1000,4,result,NULL,&id)==0,"getter request");wait_result(4);check(atomic_load(&first[4])==51,"field getter value");
 send(second,3,61,1000,5);wait_result(5);check(atomic_load(&first[5])==61,"field setter auto response");
 id=send(second,1,0xfe,1000,6);check(sx_app_cancel_request(consumer,id)==0,"cancel");wait_result(6);check(atomic_load(&kind[6])==2&&atomic_load(&code[6])==SX_CANCELLED,"Cancelled terminal");
 send(second,1,0xfe,10,7);wait_result(7);check(atomic_load(&kind[7])==2&&atomic_load(&code[7])==SX_TIMEOUT,"Timeout terminal");
 for(int i=0;i<1000&&!atomic_load(&token_events[1]);i++)pause_ms(1);
 check(atomic_load(&token_events[1])==1,"first token received one event");
 check(sx_app_release_service(consumer,first_token)==0,"release first");
 int second_before=atomic_load(&token_events[2]);
 check(probe_publish_event(provider,s,32769,&value,1)==0,"publish after first token release");
 for(int i=0;i<1000&&atomic_load(&token_events[2])==second_before;i++)pause_ms(1);
 check(atomic_load(&token_events[1])==1&&atomic_load(&token_events[2])>second_before,"independent event token lifetime");
 send(second,1,71,1000,8);wait_result(8);check(atomic_load(&first[8])==71,"independent token survives");
 check(sx_app_unsubscribe(consumer,second,32769)==0,"unsubscribe event");
 check(sx_app_unsubscribe(consumer,second,32770)==0,"unsubscribe field");
 sx_service_token *drain_token=NULL,*drain_retained=NULL;
 check(sx_app_resolve_service(consumer,probe_match(s),2000,&drain_token)==0,"drain token");
 check(sx_app_retain_service_token(consumer,drain_token,&drain_retained)==0,"retain drain token");
 check(sx_app_subscribe(consumer,drain_token,32769,drain_event,drain_state,NULL)==0,"subscribe drain state callback");
 for(int i=0;i<2000&&!atomic_load(&drain_started);i++)pause_ms(1);
 check(atomic_load(&drain_started),"state callback started");
 check(sx_app_unsubscribe(consumer,drain_token,32769)==0,"unsubscribe with active callback");
 check(sx_app_release_service(consumer,drain_token)==0,"invalidate grant before drain");
 int still_busy=sx_app_drain_service_callbacks(consumer,drain_retained,20);atomic_store(&drain_release,1);
 check(still_busy==SX_TIMEOUT,"drain includes active callback after unsubscribe");
 check(sx_app_drain_service_callbacks(consumer,drain_retained,2000)==0,"drain completes after callback");
 check(sx_app_release_service(consumer,drain_retained)==0,"release retained drain wrapper");
 uint8_t *large=malloc(1048576);check(large!=NULL,"large payload allocation");for(size_t i=0;i<1048576;i++)large[i]=(uint8_t)((i*7+5)%251);
 check(sx_app_call_with(consumer,second,1,large,1048576,2000,10,result,NULL,&id)==0,"large request submission");free(large);wait_result(10);
 send(second,1,0xfd,1000,11);wait_result(11);check(pthread_join(deferred_thread,NULL)==0,"join delayed response worker");check(atomic_load(&first[11])==0xfd,"delayed C response");
 send(second,3,0xfd,1000,14);wait_result(14);check(pthread_join(deferred_thread,NULL)==0,"join delayed Field Setter");
 check(sx_app_call_with(consumer,second,2,NULL,0,1000,15,result,NULL,&id)==0,"getter after delayed Setter");wait_result(15);check(atomic_load(&first[15])==0xfd,"delayed Setter saved actual value");
 send(second,1,0xfc,1000,12);wait_result(12);
 for(int i=0;i<2000&&atomic_load(&completions)<2;i++)pause_ms(1);
 check(atomic_load(&completions)==2&&!atomic_load(&bad),"callback publication completions");
 check(sx_app_stop_offer_service(provider,s)==0,"pause provider without destroying Field");
 int drained=SX_CONFLICT;for(int i=0;i<2000&&drained==SX_CONFLICT;i++){drained=sx_app_drain_service_callbacks(consumer,second,2000);if(drained==SX_CONFLICT)pause_ms(1);}
 check(drained==0,"drain old token callbacks after withdrawal");
 check(sx_app_offer_service(provider,s)==0,"reoffer retains initialized Field");
 sx_service_token *renewed=NULL;check(sx_app_resolve_service(consumer,probe_match(s),2000,&renewed)==0,"new token after reoffer");
 second=renewed;
 check(sx_app_call_with(consumer,second,2,NULL,0,1000,13,result,NULL,&id)==0,"getter after reoffer");wait_result(13);check(atomic_load(&first[13])==81,"Field value survived reoffer");
 send(second,1,0xfe,1000,9);
 check(sx_app_deinit(consumer)==0,"deinit drains terminal callbacks");consumer=NULL;
 check(atomic_load(&ready[9])==1,"inflight terminal before deinit returns");
 int before=atomic_load(&event_count);pause_ms(250);check(atomic_load(&event_count)==before,"no events after deinit");
 int ready_pipe[2];check(pipe(ready_pipe)==0,"create loss readiness pipe");
 char child_fd[24];snprintf(child_fd,sizeof(child_fd),"%d",ready_pipe[1]);
 char *child_argv[]={argv[0],argv[1],argv[2],"loss-consumer",child_fd,NULL};
 posix_spawn_file_actions_t actions;check(posix_spawn_file_actions_init(&actions)==0,"spawn actions");
 check(posix_spawn_file_actions_addclose(&actions,ready_pipe[0])==0,"close child read end");
 pid_t child;check(posix_spawn(&child,argv[0],&actions,NULL,child_argv,environ)==0,"spawn isolated slow consumer");posix_spawn_file_actions_destroy(&actions);
 close(ready_pipe[1]);char ready_byte=0;check(read(ready_pipe[0],&ready_byte,1)==1&&ready_byte=='R',"slow consumer ready");close(ready_pipe[0]);
 for(int i=0;i<200;i++)check(probe_publish_event(provider,s,32769,&value,1)==SX_OK,"overload publication");
 int child_status=0;check(waitpid(child,&child_status,0)==child&&WIFEXITED(child_status)&&WEXITSTATUS(child_status)==0,"isolated overload diagnostic");
 check(sx_app_stop_offer_service(provider,s)==0,"stop offer");
 check(sx_app_unregister_field(provider,s,field)==0,"unregister field");
 check(probe_publish_field(provider,s,field,&value,1)==SX_STALE_HANDLE,"unregistered field rejects update");
 check(sx_app_deinit(provider)==0,"provider deinit");
 check(!atomic_load(&bad),"callback invariants");puts("C typed Application RR/FF/1MiB/context/reentrant/cancel/timeout/event/Field/token/loss/deinit passed");return 0;
}
