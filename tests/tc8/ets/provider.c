/* C99 ETS test application. Count only memory owned by the generated codec. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "someipx.h"
/* Replies may run concurrently. Count allocations for one codec invocation at a time. */
static pthread_mutex_t codec_lock=PTHREAD_MUTEX_INITIALIZER;
static size_t live;
static void *count_malloc(size_t n) { void *p=malloc(n); if (p) ++live; return p; }
static void *count_realloc(void *p,size_t n) { int fresh=!p; void *q=realloc(p,n); if (fresh && q) ++live; return q; }
static void count_free(void *p) { if (p) --live; free(p); }
#define malloc count_malloc
#define realloc count_realloc
#define free count_free
#include "ets.c"
#undef free
#undef realloc
#undef malloc

static uint32_t reverse(uint32_t value, unsigned width) {
    uint32_t result=0;
    while (width--) { result=(result<<1)|(value&1u); value>>=1; }
    return result;
}
/* Each deployment binds the same service identity in a distinct SDK session.
 * Its management thread joins before that session and its callback state are released. */
typedef struct { uint16_t method; uint32_t delay,duration; } Control;
typedef struct {
    sx_app *app;
    pthread_t admin;
    pthread_mutex_t lock;
    pthread_cond_t ready;
    Control commands[8];
    size_t count,head;
    int closing;
    uintptr_t generation;
    uint16_t remote_event;
    uint8_t last_value[3];
} Deployment;
enum { MAX_DEPLOYMENTS = 3 }; /* UDP, TCP, multicast */
static Deployment deployments[MAX_DEPLOYMENTS];
/* The SDK may already have dispatched a callback when a watch is stopped.
 * Encode the owner slot and watch generation in its opaque user value: an old
 * callback can be recognized without keeping a heap object for every watch. */
static void *watch_context(const Deployment *d) {
    assert(d->generation < UINTPTR_MAX / MAX_DEPLOYMENTS - 1);
    return (void *)(d->generation * MAX_DEPLOYMENTS + (size_t)(d-deployments) + 1);
}
static Deployment *watch_owner(void *context) {
    return &deployments[((uintptr_t)context-1) % MAX_DEPLOYMENTS];
}
static void install_fields(Deployment *d,sx_service_id service,int reset);
static const sx_service_id service={0x0101,1,1,0};
static void enqueue(Deployment *d,Control command) {
    pthread_mutex_lock(&d->lock);
    if (!d->closing && d->count<sizeof(d->commands)/sizeof(*d->commands)) {
        d->commands[(d->head+d->count)%8]=command;
        ++d->count;
        pthread_cond_signal(&d->ready);
    }
    pthread_mutex_unlock(&d->lock);
}
static void observed(void *user,const sx_service_availability *notification) {
    (void)user; (void)notification;
}
static void notification(void *context,const sx_event_notification *event) {
    Deployment *d=watch_owner(context);
    pthread_mutex_lock(&d->lock);
    if (context==watch_context(d)) {
        assert(event->event==d->remote_event && event->len==1);
        d->last_value[event->event==0x8003 ? 0 : event->event==0x8001 ? 1 : 2]=event->data[0];
    }
    pthread_mutex_unlock(&d->lock);
}
static void sub_state(void *context,const sx_subscription_status *state) {
    (void)context; (void)state;
}
static void subscribe_available(void *context,const sx_service_availability *notice) {
    Deployment *d=watch_owner(context);
    pthread_mutex_lock(&d->lock);
    int active = context==watch_context(d);
    pthread_mutex_unlock(&d->lock);
    if (active && notice->kind==SX_SERVICE_AVAILABLE)
        assert(sx_app_subscribe(d->app,notice->token,d->remote_event,notification,sub_state,context)==SX_OK);
}
static void stop_subscription(Deployment *d,sx_watch_id *watch) {
    if (!*watch) return;
    pthread_mutex_lock(&d->lock);
    ++d->generation;
    pthread_mutex_unlock(&d->lock);
    assert(sx_app_stop_watch_service(d->app,*watch)==SX_OK);
    *watch=0;
}
static void *manage(void *user) {
    Deployment *d=user;
    sx_app *app=d->app;
    sx_watch_id watch=0,sub=0;
    struct timespec expires={0,0};
    const sx_service_match query={0x0101,244,1,0,SX_MINOR_EXACT,0,NULL,0};
    for (;;) {
        pthread_mutex_lock(&d->lock);
        while (!d->count && !d->closing) {
            if (!sub) pthread_cond_wait(&d->ready,&d->lock);
            else {
                int rc=pthread_cond_timedwait(&d->ready,&d->lock,&expires);
                if (rc==ETIMEDOUT) break;
                assert(rc==0);
            }
        }
        if (!d->count) {
            int done=d->closing;
            pthread_mutex_unlock(&d->lock);
            stop_subscription(d,&sub);
            if (done) {
                if (watch) assert(sx_app_stop_watch_service(app,watch)==SX_OK);
                return NULL;
            }
            continue;
        }
        Control cmd=d->commands[d->head];
        d->head=(d->head+1)%8;
        --d->count;
        pthread_mutex_unlock(&d->lock);
        sleep(cmd.delay);
        if (cmd.method==50) {
            if (!watch) continue;
            stop_subscription(d,&sub);
            if (cmd.duration) {
                assert(sx_app_watch_service(app,query,subscribe_available,watch_context(d),&sub)==SX_OK);
                assert(clock_gettime(CLOCK_REALTIME,&expires)==0);
                expires.tv_sec+=cmd.duration;
            }
            continue;
        }
        if (cmd.method==47 || cmd.method==48) {
            if (cmd.method==47 && !watch) assert(sx_app_watch_service(app,query,observed,NULL,&watch)==SX_OK);
            if (cmd.method==48 && watch) {
                stop_subscription(d,&sub);
                assert(sx_app_stop_watch_service(app,watch)==SX_OK);
                watch=0;
            }
            continue;
        }
        assert(sx_app_stop_offer_service(app,service)==SX_OK);
        install_fields(d,service,1);
        sleep(cmd.duration);
        assert(sx_app_offer_service(app,service)==SX_OK);
    }
}
static uint32_t read_be_u32(const uint8_t *p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
static void handle(void *user, const sx_app_request *req, sx_response *response) {
    Deployment *d=user;
    uint8_t out[1024];
    size_t len=0, input_len=req->len;
    sx_codec_result rc;

#define ECHO(id, Type, codec) case id: { Type v; rc=codec##_decode(req->data,input_len,&v); \
    if (rc==SX_CODEC_OK) { rc=codec##_encode(&v,out,sizeof(out),&len); codec##_free(&v); } break; }
    if (req->method>=59 && req->method<=61) {
        pthread_mutex_lock(&d->lock);
        uint8_t value=d->last_value[req->method-59];
        pthread_mutex_unlock(&d->lock);
        assert(sx_response_set(response,req->len ? SX_ERROR : SX_RESPONSE,
                req->len ? SX_RETURN_MALFORMED_MESSAGE : SX_RETURN_OK,&value,req->len ? 0 : 1)==SX_OK);
        return;
    }
    if (req->method==50) {
        if (req->len!=8) return;
        uint32_t delay=read_be_u32(req->data),duration=read_be_u32(req->data+4);
        if (delay<=3 && duration<=30) enqueue(d,(Control){50,delay,duration});
        return;
    }
    if (req->method==47 || req->method==48) {
        if (req->len==1 && req->data[0]<=3) enqueue(d,(Control){req->method,req->data[0],0});
        return;
    }
    if (req->method==1 || req->method==2) {
        if (req->len!=(req->method==1 ? 0u : 8u)) return;
        uint32_t delay=req->method==1 ? 0 : read_be_u32(req->data);
        uint32_t duration=req->method==1 ? 1 : read_be_u32(req->data+4);
        if (delay>3 || duration>5) return;
        enqueue(d,(Control){req->method,delay,duration});
        return;
    }
    if ((req->method>=3 && req->method<=6) || req->method==58) {
        TriggerTiming t;
        if (trigger_timing_decode(req->data,req->len,&t)!=SX_CODEC_OK ||
            t.delay>3 || t.duration>5 || !t.interval) return;
        sleep(t.delay);
        const uint16_t event=req->method==58 ? 0x800b : (uint16_t)(0x8001+req->method-3);
        for (uint32_t elapsed=0;elapsed<t.duration;) {
            if (elapsed) sleep(t.interval);
            uint8_t value=(uint8_t)(42+elapsed);
            uint8_t array[]={0,0,0,2,value,255};
            assert(sx_app_publish_event(d->app,req->service,event, req->method==4 ? array : &value,
                                        req->method==4 ? sizeof(array) : 1,NULL,NULL)==SX_OK);
            if (t.interval>=t.duration-elapsed) break;
            elapsed+=t.interval;
        }
        return;
    }
    assert(pthread_mutex_lock(&codec_lock)==0);
    /* Only echoUINT8Array ignores bytes after its sole, complete argument. */
    if (req->method==9 && input_len>=4) {
        uint32_t n=read_be_u32(req->data);
        if (n<=input_len-4) input_len=4+(size_t)n;
    }
    switch (req->method) {
        ECHO(11, ByteValue, byte_value)
        ECHO(8, ByteValue, byte_value)
        ECHO(9, ByteArray, byte_array)
        ECHO(10, ByteValue, byte_value)
        ECHO(14, SignedByte, signed_byte)
        ECHO(18, RealValue, real_value)
        ECHO(19, FixedEight, fixed_eight)
        ECHO(20, FixedSixteen, fixed_sixteen)
        ECHO(21, UtfEight, utf_eight)
        ECHO(22, UtfSixteen, utf_sixteen)
        ECHO(23, Mode, mode)
        ECHO(25, Choice, choice)
        ECHO(52, WideSigned, wide_signed)
        ECHO(53, Matrix, matrix)
        ECHO(54, StaticArray, static_array)
        ECHO(55, LimitedArray, limited_array)
        ECHO(62, ShortArray, short_array)
        ECHO(63, MediumArray, medium_array)
        ECHO(41, ByteArray, byte_array)
        ECHO(43, ByteValue, byte_value)
        ECHO(39, ByteValue, byte_value)
        case 31: {
            Summands v; rc=summands_decode(req->data,req->len,&v);
            if (!rc) { Sum sum={ (uint32_t)v.first+v.second }; rc=sum_encode(&sum,out,sizeof(out),&len); }
            break;
        }
        case 65: {
            EtsBitfields v; rc=ets_bitfields_decode(req->data,req->len,&v);
            if (!rc) { v.first=(uint8_t)reverse(v.first,8); v.second=(uint16_t)reverse(v.second,16);
                v.third=reverse(v.third,32); rc=ets_bitfields_encode(&v,out,sizeof(out),&len); }
            break;
        }
        case 35: {
            CommonDatatypes v; rc=common_datatypes_decode(req->data,req->len,&v);
            if (!rc) { CommonDatatypesReply reply={v.f64_value,v.f32_value,v.i32_value,v.i16_value,v.i8_value,
                v.u32_value,v.u16_value,v.u8_value,v.boolean};
                rc=common_datatypes_reply_encode(&reply,out,sizeof(out),&len); }
            break;
        }
        default: abort();
    }
    assert(!live);
    assert(pthread_mutex_unlock(&codec_lock)==0);
    assert(rc!=SX_CODEC_BUFFER_TOO_SMALL);
    assert(sx_response_set(response, rc ? SX_ERROR : SX_RESPONSE, rc ? SX_RETURN_MALFORMED_MESSAGE : SX_RETURN_OK,
                           rc ? NULL : out,rc ? 0 : len)==SX_OK);
}
static void install_fields(Deployment *d,sx_service_id service,int reset) {
    const sx_field_accessors fields[]={{1,0,1,37,0,0x8005},{1,1,1,38,39,0x8006},
                                      {1,1,1,40,41,0x8007},{1,1,1,42,43,0x8008}};
    const uint8_t initial[][6]={{1},{7},{0,0,0,2,1,2},{9}};
    const size_t widths[]={1,1,6,1};
    for (size_t i=0;i<4;++i) {
        if (reset) assert(sx_app_unregister_field(d->app,service,fields[i])==SX_OK);
        assert(sx_app_register_field(d->app,service,fields[i],1,initial[i],widths[i],i ? handle : NULL,d)==SX_OK);
    }
}
static void deploy(Deployment *d, const char *socket, const char *config, unsigned event, const char *name) {
    const unsigned methods[]={1,2,3,4,5,6,11,47,48,50,58,59,60,61,8,9,10,14,18,19,20,21,22,23,25,31,35,52,53,54,55,62,63,65};
    assert(event==0x8001 || event==0x8003 || event==0x800b);
    d->remote_event=(uint16_t)event;
    assert(pthread_mutex_init(&d->lock,NULL)==0);
    assert(pthread_cond_init(&d->ready,NULL)==0);
    assert(sx_app_connect((const uint8_t*)socket,strlen(socket),(const uint8_t*)name,strlen(name),
                          (const uint8_t*)config,strlen(config),&d->app)==SX_OK);
    for (size_t i=0;i<sizeof(methods)/sizeof(*methods);++i)
        assert(sx_app_register_request_handler(d->app,service,methods[i],handle,d)==SX_OK);
    install_fields(d,service,0);
    assert(sx_app_offer_service(d->app,service)==SX_OK);
    assert(pthread_create(&d->admin,NULL,manage,d)==0);
}
int main(int argc, char **argv) {
    assert(argc>=5 && (argc-2)%3==0 && (argc-2)/3<=MAX_DEPLOYMENTS);
    int n=(argc-2)/3;
    for (int i=0;i<n;++i) {
        char **args=&argv[2+i*3];
        deploy(&deployments[i],argv[1],args[0],(unsigned)strtoul(args[1],NULL,10),args[2]);
    }
    puts("READY"); fflush(stdout);
    (void)getchar();
    for (int i=0;i<n;++i) {
        Deployment *d=&deployments[i];
        pthread_mutex_lock(&d->lock);
        d->closing=1;
        pthread_cond_signal(&d->ready);
        pthread_mutex_unlock(&d->lock);
        assert(pthread_join(d->admin,NULL)==0);
        assert(sx_app_deinit(d->app)==SX_OK);
        assert(pthread_cond_destroy(&d->ready)==0);
        assert(pthread_mutex_destroy(&d->lock)==0);
    }
    return 0;
}
