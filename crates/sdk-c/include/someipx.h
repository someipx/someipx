#ifndef SOMEIPX_APPLICATION_H
#define SOMEIPX_APPLICATION_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* All functions return SX_OK or one of these errors. Callback error/status
 * fields use exactly the same space. No arithmetic encoding or positive errors. */
typedef enum {
 SX_OK=0, SX_INVALID_ARGUMENT=-1, SX_INTERNAL=-2, SX_UNSUPPORTED=-3,
 SX_CALLBACK_FORBIDDEN=-4, SX_INVALID_CONFIG=-5, SX_CONFLICT=-6,
 SX_NOT_OWNER=-7, SX_STALE_HANDLE=-8, SX_ALREADY_RELEASED=-9,
 SX_UNAVAILABLE=-10, SX_TIMEOUT=-11, SX_CANCELLED=-12,
 SX_DISCONNECTED=-13, SX_RESOURCE_EXHAUSTED=-14, SX_INVALID_MESSAGE=-15,
 SX_TRANSPORT=-16
} sx_result;
/* Wire response codes are separate from local API errors. Unknown codes are
 * preserved by casting any value in [0,255] to sx_return_code. */
typedef enum {
 SX_RETURN_OK=0, SX_RETURN_NOT_OK=1, SX_RETURN_UNKNOWN_SERVICE=2,
 SX_RETURN_UNKNOWN_METHOD=3, SX_RETURN_NOT_READY=4, SX_RETURN_NOT_REACHABLE=5,
 SX_RETURN_TIMEOUT=6, SX_RETURN_WRONG_PROTOCOL_VERSION=7,
 SX_RETURN_WRONG_INTERFACE_VERSION=8, SX_RETURN_MALFORMED_MESSAGE=9,
 SX_RETURN_WRONG_MESSAGE_TYPE=10, SX_RETURN_E2E_REPEATED=11,
 SX_RETURN_E2E_WRONG_SEQUENCE=12, SX_RETURN_E2E=13,
 SX_RETURN_E2E_NOT_AVAILABLE=14, SX_RETURN_E2E_NO_NEW_DATA=15,
 SX_RETURN_RESERVED_MAX=255
} sx_return_code;
typedef struct sx_app sx_app;
typedef struct sx_service_token sx_service_token;
typedef struct sx_response sx_response;
typedef struct sx_deferred_response sx_deferred_response;
typedef uint64_t sx_watch_id;
typedef struct { uint16_t service_id,instance_id; uint8_t major; uint32_t minor; } sx_service_id;
typedef enum { SX_INSTANCE_EXACT=0, SX_INSTANCE_ANY=1 } sx_instance_match;
typedef enum { SX_MINOR_EXACT=0, SX_MINOR_ANY=1, SX_MINOR_AT_LEAST=2 } sx_minor_match;
typedef struct {
 uint16_t service_id,instance_id; uint8_t major,instance_is_any;
 sx_minor_match minor_match; uint32_t minor;
 const uint8_t *domain; size_t domain_len; /* NULL/0 selects configured binding */
} sx_service_match;
#define SX_METHOD_ANY UINT32_C(65536)
/* Business Method/accessor IDs are [1,32766]; Event/notifier IDs are
 * [32769,65534]. SX_METHOD_ANY selects declared ordinary methods, not an ID. */
typedef struct {
 uint64_t daemon_boot,trace_id,deadline_unix_ms;
 uint8_t origin_kind,transport; uint16_t client_id; uint64_t session_id;
 const uint8_t *caller; size_t caller_len; const uint8_t *peer; size_t peer_len;
} sx_request_context;
typedef enum { SX_E2E_UNPROTECTED=0,SX_E2E_OK=1,SX_E2E_OK_SOME_LOST=2,SX_E2E_REPEATED=3,SX_E2E_WRONG_SEQUENCE=4,SX_E2E_NO_NEW_DATA=5,SX_E2E_ERROR=6 } sx_profile_check_status;
typedef enum { SX_SM_DISABLED=0,SX_SM_NO_DATA=1,SX_SM_INIT=2,SX_SM_VALID=3,SX_SM_INVALID=4 } sx_sm_state;
typedef struct { sx_profile_check_status profile; sx_sm_state state; } sx_e2e_status;
typedef struct { sx_e2e_status e2e; sx_service_id service; uint16_t method; const uint8_t *data; size_t len; sx_request_context context; } sx_app_request;
typedef enum { SX_RESPONSE=0,SX_ERROR=1 } sx_response_kind;
typedef enum { SX_RESULT_SENT=0,SX_RESULT_RESPONSE=1,SX_RESULT_FAILED=2 } sx_result_kind;
typedef struct {
 sx_e2e_status e2e; uint64_t request_id,context; sx_result_kind kind;
 sx_response_kind response_kind; sx_return_code return_code; sx_result error;
 const uint8_t *data; size_t len;
} sx_app_result;
typedef struct { sx_e2e_status e2e; sx_service_id service; uint16_t event; const uint8_t *data; size_t len; } sx_event_notification;
typedef struct { uint8_t has_getter,has_setter,has_notifier; uint16_t getter,setter,notifier; } sx_field_accessors;
typedef enum { SX_SERVICE_AVAILABLE=0,SX_SERVICE_UNAVAILABLE=1,SX_SERVICE_FAILED=2 } sx_availability_kind;
typedef struct { sx_availability_kind kind; sx_service_id service; sx_service_token *token; sx_result error; } sx_service_availability;
typedef enum { SX_SUB_WAITING_SERVICE=0,SX_SUB_WAITING_TRANSPORT=1,SX_SUB_PENDING_ACK=2,SX_SUB_ACTIVE=3,SX_SUB_REJECTED=4,SX_SUB_EXPIRED=5,SX_SUB_RECOVERING=6,SX_SUB_CLOSED=7 } sx_subscription_state;
typedef struct { uint32_t kind; uint8_t state; sx_result error; } sx_subscription_status; /* kind 0 state, 1 failure */
typedef void (*sx_request_handler)(void *,const sx_app_request *,sx_response *);
typedef void (*sx_method_result_handler)(void *,const sx_app_result *);
typedef void (*sx_event_handler)(void *,const sx_event_notification *);
typedef void (*sx_availability_handler)(void *,const sx_service_availability *);
typedef void (*sx_subscription_handler)(void *,const sx_subscription_status *);
typedef void (*sx_completion_handler)(void *,sx_result);
typedef void (*sx_data_loss_handler)(void *,uint64_t);

/* All inbound structs, payloads and UTF-8 strings are callback-scoped borrows.
 * Inputs to submit functions are copied before return. Never unwind/longjmp
 * through a callback. Output handles are zeroed on argument/submission failure.
 * Application/token pointers must be live, and cannot race destruction/release.
 * No fixed business payload ceiling; admission uses per-app byte/concurrency budgets. */
int32_t sx_app_connect(const uint8_t *path,size_t path_len,const uint8_t *name,size_t name_len,const uint8_t *config,size_t config_len,sx_app **out);
/* Deinit blocks and drains accepted completions/active callbacks. On timeout it
 * preserves app/token/context for retry. Only success destroys the app. Stop
 * other threads using app first. The deadline comes from sdk.control_timeout_ms. */
int32_t sx_app_deinit(sx_app *);
typedef enum { SX_CONTROL_OFFLINE=0, SX_CONTROL_RECONCILING=1, SX_CONTROL_ONLINE=2 } sx_control_state;
typedef enum { SX_ROUTE_CENTRALIZED=0, SX_ROUTE_DIRECT_ONLINE=1, SX_ROUTE_UNAVAILABLE=3 } sx_method_route;
typedef sx_method_route sx_event_route;
typedef enum {
 SX_UNAVAILABLE_NONE=0, SX_UNAVAILABLE_APP_CLOSED=1, SX_UNAVAILABLE_WRONG_TOKEN_OWNER=2,
 SX_UNAVAILABLE_TOKEN_RELEASED=3, SX_UNAVAILABLE_INVALID_METHOD=4,
 SX_UNAVAILABLE_CONTROL_OFFLINE=5, SX_UNAVAILABLE_CONTROL_RECONCILING=6,
 SX_UNAVAILABLE_INVALID_EVENT=7, SX_UNAVAILABLE_NOT_SUBSCRIBED=8,
 SX_UNAVAILABLE_SUBSCRIPTION_INACTIVE=9
} sx_unavailable_reason;
typedef struct { sx_method_route route; sx_unavailable_reason reason; } sx_method_path_status;
typedef struct { sx_event_route route; sx_unavailable_reason reason; } sx_event_path_status;
/* Returns 1 only when the daemon control session is online. */
int32_t sx_app_is_connected(sx_app *,int32_t *out_connected);
int32_t sx_app_control_state(sx_app *,int32_t *out_state);
int32_t sx_app_method_path(sx_app *,sx_service_token *,uint16_t method,sx_method_path_status *out_status);
int32_t sx_app_event_path(sx_app *,sx_service_token *,uint16_t event,sx_event_path_status *out_status);
int32_t sx_app_set_data_loss_handler(sx_app *,sx_data_loss_handler,void *user);
int32_t sx_app_register_request_handler(sx_app *,sx_service_id,uint32_t method,sx_request_handler,void *user);
int32_t sx_app_unregister_request_handler(sx_app *,sx_service_id,uint32_t method);
int32_t sx_app_register_field(sx_app *,sx_service_id,sx_field_accessors,uint8_t has_initial,const uint8_t *initial,size_t len,sx_request_handler setter_or_null,void *user);
int32_t sx_app_unregister_field(sx_app *,sx_service_id,sx_field_accessors);
int32_t sx_app_offer_service(sx_app *,sx_service_id);
int32_t sx_app_stop_offer_service(sx_app *,sx_service_id);
/* Callback-scoped builder. Response supports nonzero application return codes;
 * Error represents explicit error details or generic SOME/IP errors. Invalid
 * kind/code (including Error+OK, internal 5/6) leaves the builder unchanged.
 * An unanswered RR defaults to Response(NOT_OK, empty). FF never replies. */
int32_t sx_response_set(sx_response *,sx_response_kind,sx_return_code,const uint8_t *data,size_t len);
int32_t sx_response_defer(sx_response *,sx_deferred_response **out);
/* Validation and local submission failures preserve the deferred capability for
 * retry. Accepted completion waits for local ACK. Release the object once even
 * after completion; unanswered release sends Response(NOT_OK). */
int32_t sx_deferred_response_complete(sx_deferred_response *,sx_response_kind,sx_return_code,const uint8_t *data,size_t len);
int32_t sx_deferred_response_release(sx_deferred_response *);
/* Submission is nonblocking and callback-safe. NULL completion means discard
 * acknowledgement; accepted work still executes. Binds offer/Field generation. */
int32_t sx_app_publish_event(sx_app *,sx_service_id,uint16_t event,const uint8_t *data,size_t len,sx_completion_handler,void *user);
int32_t sx_app_publish_field(sx_app *,sx_service_id,sx_field_accessors,const uint8_t *data,size_t len,sx_completion_handler,void *user);
/* Multiple observers allowed; stop invalidates only this observer's grants.
 * Watch context lives until successful deinit (stop does not drain callbacks).
 * Match actual Offer minor, also >= configured interface minimum. Tokens and
 * availability carry actual minor. Only declared instances grant tokens; one
 * service/instance/major binds to one domain per app, as in the Rust SDK. */
int32_t sx_app_watch_service(sx_app *,sx_service_match,sx_availability_handler,void *user,sx_watch_id *out_watch);
int32_t sx_app_stop_watch_service(sx_app *,sx_watch_id);
int32_t sx_app_resolve_service(sx_app *,sx_service_match,uint64_t timeout_ms,sx_service_token **out);
/* Available tokens are borrowed. Retain to save across callbacks (max 256
 * wrappers/app). Retained releases are local; resolve grants revoke on release.
 * Withdrawal/stop invalidates all aliases. Never release a borrowed token. */
int32_t sx_app_retain_service_token(sx_app *,sx_service_token *,sx_service_token **out);
int32_t sx_app_release_service(sx_app *,sx_service_token *);
int32_t sx_app_drain_service_callbacks(sx_app *,sx_service_token *,uint64_t timeout_ms);
/* No pre-registration required. call is RR, post is FF; call_with supports both
 * and returns SENT for FF. Each accepted call owns one completion. A callback
 * may run before return; context is the correlation key. Local failure does not
 * invoke callback. Timeout/cancel does not prove the remote did not execute. */
int32_t sx_app_call(sx_app *,sx_service_token *,uint16_t method,const uint8_t *data,size_t len,uint64_t timeout_ms,sx_method_result_handler,void *user,uint64_t *out_request_id);
int32_t sx_app_call_with(sx_app *,sx_service_token *,uint16_t method,const uint8_t *data,size_t len,uint64_t timeout_ms,uint64_t context,sx_method_result_handler,void *user,uint64_t *out_request_id);
int32_t sx_app_post(sx_app *,sx_service_token *,uint16_t method,const uint8_t *data,size_t len,uint64_t timeout_ms,sx_completion_handler,void *user,uint64_t *out_request_id);
/* Optional streaming mode: call_with(NULL handler) selects a previously
 * registered shared handler. A non-NULL per-call handler always takes precedence.
 * user then belongs to the registration; call_with's user is ignored. */
int32_t sx_app_register_method_result_handler(sx_app *,sx_service_token *,uint16_t method,sx_method_result_handler,void *user);
int32_t sx_app_unregister_method_result_handler(sx_app *,sx_service_token *,uint16_t method);
int32_t sx_app_cancel_request(sx_app *,uint64_t request_id);
/* Installs both callbacks before submitting, without waiting. Initial Field
 * values may arrive before Active or return. wait_active is optional and never
 * starts another subscription. user lives through drain/deinit. */
int32_t sx_app_subscribe(sx_app *,sx_service_token *,uint16_t event,sx_event_handler,sx_subscription_handler,void *user);
int32_t sx_app_subscribe_wait_active(sx_app *,sx_service_token *,uint16_t event,uint64_t timeout_ms);
int32_t sx_app_unsubscribe(sx_app *,sx_service_token *,uint16_t event);
/* Callback-safe: query, call/post/cancel, subscribe, watch, retain/local release,
 * publish, response builders. Other lifecycle/management/wait operations return
 * SX_CALLBACK_FORBIDDEN in callbacks. Deferred release is also callback-safe. */

/* Process-level hooks for embedded upper frameworks (e.g. ara::exec / ara::log). */
typedef enum {
 SX_THREAD_IO=0, SX_THREAD_CONTROL=1, SX_THREAD_BUSINESS=2, SX_THREAD_SUBSCRIPTION=3
} sx_thread_role;
typedef struct {
 sx_thread_role role;
 size_t index;
 const uint8_t *name;
 size_t name_len;
} sx_thread_start_info;
typedef void (*sx_thread_start_handler)(void *user,const sx_thread_start_info *info);
/* Install or clear (handler == NULL) the hook invoked once on each newly
 * spawned SDK worker thread. Not callable from a callback. */
int32_t sx_set_thread_start_hook(sx_thread_start_handler handler,void *user);

typedef enum {
 SX_LOG_OFF=0, SX_LOG_ERROR=1, SX_LOG_WARN=2, SX_LOG_INFO=3, SX_LOG_DEBUG=4, SX_LOG_TRACE=5
} sx_log_level;
typedef struct {
 sx_log_level level;
 uint64_t wall_unix_ms;
 uint64_t mono_ms;
 uint32_t pid;
 uint8_t has_thread_id;
 uint64_t thread_id;
 uint8_t truncated;
 const uint8_t *target;
 size_t target_len;
 const uint8_t *thread_name;
 size_t thread_name_len;
 const uint8_t *message;
 size_t message_len;
} sx_log_record;
typedef void (*sx_log_handler)(void *user,const sx_log_record *record);
/* Install or clear (handler == NULL) the process-wide external log callback.
 * When cleared, logging restores the default stderr output with no local files
 * or background sink thread. Not callable from a callback. */
int32_t sx_set_log_handler(sx_log_handler handler,void *user);
/* Route SDK logs to an explicit bounded rotating file sink (max_bytes >= 65536,
 * keep_files 1..=64). Not callable from a callback. */
int32_t sx_set_log_file(const uint8_t *path,size_t path_len,uint64_t max_bytes,uint8_t keep_files);
/* Update the global SDK log level at runtime (clears target prefix overrides). */
int32_t sx_set_log_level(sx_log_level level);
/* Parse and apply a compact SDK log filter spec at runtime (e.g. "warn,sdk.call=debug"). */
int32_t sx_set_log_filter(const uint8_t *spec,size_t spec_len);
/* Parse and apply a process-wide log rate-limit spec at runtime
 * (e.g. "off", "default", "20/500ms", or "protocol=30/250ms,data=10/1s"). */
int32_t sx_set_log_rate_limit(const uint8_t *spec,size_t spec_len);
#ifdef __cplusplus
}
#endif
#endif
