#ifndef SOMEIPX_APPLICATION_HPP
#define SOMEIPX_APPLICATION_HPP

// Zero-dependency header-only C++17 RAII wrapper over the canonical C99 ABI
// (`someipx.h`). Compatible with `-fno-exceptions` and `-fno-rtti` builds.
// All inbound payloads and strings delivered to callbacks are callback-scoped
// borrows; copy them if they must outlive the callback.

#include "someipx.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace someipx {

/// Non-owning view over contiguous bytes, usable in C++17 without std::span.
class ByteView {
 public:
  constexpr ByteView() noexcept : data_(nullptr), size_(0) {}
  constexpr ByteView(const uint8_t* data, size_t size) noexcept
      : data_(data), size_(size) {}
  ByteView(const std::vector<uint8_t>& bytes) noexcept
      : data_(bytes.data()), size_(bytes.size()) {}
  template <size_t N>
  constexpr ByteView(const std::array<uint8_t, N>& bytes) noexcept
      : data_(bytes.data()), size_(N) {}

  static ByteView from_string(std::string_view text) noexcept {
    return ByteView(reinterpret_cast<const uint8_t*>(text.data()), text.size());
  }

  constexpr const uint8_t* data() const noexcept { return data_; }
  constexpr size_t size() const noexcept { return size_; }
  constexpr bool empty() const noexcept { return size_ == 0; }

  std::string_view as_string_view() const noexcept {
    return std::string_view(reinterpret_cast<const char*>(data_), size_);
  }

 private:
  const uint8_t* data_;
  size_t size_;
};

/// Exception-free result pairing an `sx_result` status code with an optional value.
template <typename T>
class Result {
 public:
  static Result ok(T value) noexcept(std::is_nothrow_move_constructible_v<T>) {
    return Result(SX_OK, std::move(value));
  }
  static Result err(sx_result code) noexcept {
    return Result(code == SX_OK ? SX_INTERNAL : code, std::nullopt);
  }

  bool ok() const noexcept { return status_ == SX_OK && value_.has_value(); }
  explicit operator bool() const noexcept { return ok(); }
  sx_result status() const noexcept { return status_; }

  T& value() & noexcept { return *value_; }
  const T& value() const& noexcept { return *value_; }
  T&& take() && noexcept { return std::move(*value_); }

 private:
  Result(sx_result status, std::optional<T> value) noexcept(
      std::is_nothrow_move_constructible_v<T>)
      : status_(status), value_(std::move(value)) {}

  sx_result status_;
  std::optional<T> value_;
};

/// Move-only RAII wrapper for a deferred method or Field Setter response.
/// Automatically releases the handle on destruction if not already released.
class DeferredResponse {
 public:
  DeferredResponse() noexcept = default;
  explicit DeferredResponse(sx_deferred_response* handle) noexcept
      : handle_(handle) {}

  DeferredResponse(const DeferredResponse&) = delete;
  DeferredResponse& operator=(const DeferredResponse&) = delete;

  DeferredResponse(DeferredResponse&& other) noexcept
      : handle_(std::exchange(other.handle_, nullptr)) {}
  DeferredResponse& operator=(DeferredResponse&& other) noexcept {
    if (this != &other) {
      (void)release();
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }

  ~DeferredResponse() noexcept { (void)release(); }

  bool valid() const noexcept { return handle_ != nullptr; }
  explicit operator bool() const noexcept { return valid(); }
  sx_deferred_response* raw() const noexcept { return handle_; }

  sx_result complete(sx_response_kind kind, sx_return_code return_code,
                     ByteView payload = {}) noexcept {
    if (!handle_) {
      return SX_ALREADY_RELEASED;
    }
    return static_cast<sx_result>(sx_deferred_response_complete(
        handle_, kind, return_code, payload.data(), payload.size()));
  }

  sx_result release() noexcept {
    if (!handle_) {
      return SX_OK;
    }
    sx_deferred_response* h = std::exchange(handle_, nullptr);
    return static_cast<sx_result>(sx_deferred_response_release(h));
  }

 private:
  sx_deferred_response* handle_ = nullptr;
};

/// Callback-scoped response builder passed to request and Field Setter handlers.
class ResponseBuilder {
 public:
  explicit ResponseBuilder(sx_response* raw) noexcept : raw_(raw) {}

  sx_result set(sx_response_kind kind, sx_return_code return_code,
                ByteView payload = {}) noexcept {
    return static_cast<sx_result>(sx_response_set(
        raw_, kind, return_code, payload.data(), payload.size()));
  }

  Result<DeferredResponse> defer() noexcept {
    sx_deferred_response* out = nullptr;
    const auto rc = static_cast<sx_result>(sx_response_defer(raw_, &out));
    if (rc != SX_OK) {
      return Result<DeferredResponse>::err(rc);
    }
    return Result<DeferredResponse>::ok(DeferredResponse(out));
  }

  sx_response* raw() const noexcept { return raw_; }

 private:
  sx_response* raw_;
};

namespace detail {

struct ServiceKey {
  uint16_t service_id;
  uint16_t instance_id;
  uint8_t major;
  uint32_t minor;

  static ServiceKey from(sx_service_id s) noexcept {
    return ServiceKey{s.service_id, s.instance_id, s.major, s.minor};
  }

  bool operator<(const ServiceKey& o) const noexcept {
    if (service_id != o.service_id) return service_id < o.service_id;
    if (instance_id != o.instance_id) return instance_id < o.instance_id;
    if (major != o.major) return major < o.major;
    return minor < o.minor;
  }
};

struct RequestHandlerKey {
  ServiceKey service;
  uint32_t method;

  bool operator<(const RequestHandlerKey& o) const noexcept {
    if (service < o.service) return true;
    if (o.service < service) return false;
    return method < o.method;
  }
};

struct FieldKey {
  ServiceKey service;
  uint8_t has_getter;
  uint8_t has_setter;
  uint8_t has_notifier;
  uint16_t getter;
  uint16_t setter;
  uint16_t notifier;

  static FieldKey from(sx_service_id s, sx_field_accessors a) noexcept {
    return FieldKey{
        ServiceKey::from(s),
        static_cast<uint8_t>(a.has_getter != 0 ? 1 : 0),
        static_cast<uint8_t>(a.has_setter != 0 ? 1 : 0),
        static_cast<uint8_t>(a.has_notifier != 0 ? 1 : 0),
        a.has_getter != 0 ? a.getter : static_cast<uint16_t>(0),
        a.has_setter != 0 ? a.setter : static_cast<uint16_t>(0),
        a.has_notifier != 0 ? a.notifier : static_cast<uint16_t>(0),
    };
  }

  bool operator<(const FieldKey& o) const noexcept {
    if (service < o.service) return true;
    if (o.service < service) return false;
    if (has_getter != o.has_getter) return has_getter < o.has_getter;
    if (has_setter != o.has_setter) return has_setter < o.has_setter;
    if (has_notifier != o.has_notifier) return has_notifier < o.has_notifier;
    if (getter != o.getter) return getter < o.getter;
    if (setter != o.setter) return setter < o.setter;
    return notifier < o.notifier;
  }
};

struct TokenMemberKey {
  uintptr_t token;
  uint16_t member;

  static TokenMemberKey from(sx_service_token* t, uint16_t m) noexcept {
    return TokenMemberKey{reinterpret_cast<uintptr_t>(t), m};
  }

  bool operator<(const TokenMemberKey& o) const noexcept {
    if (token != o.token) return token < o.token;
    return member < o.member;
  }
};

struct CallbackNode {
  std::unique_ptr<CallbackNode> next;
  virtual ~CallbackNode() = default;
};

struct CallbackRegistry {
  std::mutex mu;
  // Active handlers whose C unregister API confirms zero in-flight callbacks
  // before returning SX_OK (destroyed immediately on successful unregister).
  std::map<RequestHandlerKey, std::unique_ptr<CallbackNode>> request_handlers;
  std::map<FieldKey, std::unique_ptr<CallbackNode>> field_setters;
  std::map<TokenMemberKey, std::unique_ptr<CallbackNode>> result_handlers;
  // Token-scoped subscriptions and retired unsubscribed handlers; reclaimed
  // together when `sx_app_drain_service_callbacks` confirms drain, or moved to
  // `app_retired` if released without draining (avoiding pointer-reuse ABA).
  std::map<TokenMemberKey, std::unique_ptr<CallbackNode>> subscriptions;
  std::map<uintptr_t, std::unique_ptr<CallbackNode>> token_retired;
  // Watches and data-loss handlers whose C stop/replace calls do not drain
  // in-flight callbacks (`someipx.h` requires context to live until `deinit`).
  std::map<sx_watch_id, std::unique_ptr<CallbackNode>> watches;
  std::unique_ptr<CallbackNode> data_loss;
  std::unique_ptr<CallbackNode> app_retired;
  std::unordered_set<CallbackNode*> oneshot;

  static void push_chain(std::unique_ptr<CallbackNode>& head,
                         std::unique_ptr<CallbackNode> node) noexcept {
    if (!node) {
      return;
    }
    node->next = std::move(head);
    head = std::move(node);
  }

  static void splice_chain(std::unique_ptr<CallbackNode>& dst,
                           std::unique_ptr<CallbackNode> src) noexcept {
    while (src) {
      auto next = std::move(src->next);
      push_chain(dst, std::move(src));
      src = std::move(next);
    }
  }

  static void destroy_chain(std::unique_ptr<CallbackNode> head) noexcept {
    while (head) {
      auto next = std::move(head->next);
      head.reset();
      head = std::move(next);
    }
  }

  void track_oneshot(CallbackNode* node) {
    std::lock_guard<std::mutex> lock(mu);
    oneshot.insert(node);
  }

  bool detach_oneshot(CallbackNode* node) noexcept {
    std::lock_guard<std::mutex> lock(mu);
    return oneshot.erase(node) > 0;
  }

  void set_data_loss(std::unique_ptr<CallbackNode> node) noexcept {
    std::lock_guard<std::mutex> lock(mu);
    push_chain(app_retired, std::move(data_loss));
    data_loss = std::move(node);
  }

  void insert_request_handler(RequestHandlerKey key,
                              std::unique_ptr<CallbackNode> node) {
    std::unique_ptr<CallbackNode> replaced;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto& slot = request_handlers[key];
      replaced = std::move(slot);
      slot = std::move(node);
    }
    destroy_chain(std::move(replaced));
  }

  void erase_request_handler(RequestHandlerKey key) noexcept {
    std::unique_ptr<CallbackNode> removed;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto it = request_handlers.find(key);
      if (it != request_handlers.end()) {
        removed = std::move(it->second);
        request_handlers.erase(it);
      }
    }
    destroy_chain(std::move(removed));
  }

  void insert_field_setter(FieldKey key, std::unique_ptr<CallbackNode> node) {
    std::unique_ptr<CallbackNode> replaced;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto& slot = field_setters[key];
      replaced = std::move(slot);
      slot = std::move(node);
    }
    destroy_chain(std::move(replaced));
  }

  void erase_field_setter(FieldKey key) noexcept {
    std::unique_ptr<CallbackNode> removed;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto it = field_setters.find(key);
      if (it != field_setters.end()) {
        removed = std::move(it->second);
        field_setters.erase(it);
      }
    }
    destroy_chain(std::move(removed));
  }

  void insert_result_handler(sx_service_token* token, uint16_t method,
                             std::unique_ptr<CallbackNode> node) {
    std::unique_ptr<CallbackNode> replaced;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto& slot = result_handlers[TokenMemberKey::from(token, method)];
      replaced = std::move(slot);
      slot = std::move(node);
    }
    destroy_chain(std::move(replaced));
  }

  void erase_result_handler(sx_service_token* token, uint16_t method) noexcept {
    std::unique_ptr<CallbackNode> removed;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto it = result_handlers.find(TokenMemberKey::from(token, method));
      if (it != result_handlers.end()) {
        removed = std::move(it->second);
        result_handlers.erase(it);
      }
    }
    destroy_chain(std::move(removed));
  }

  void insert_subscription(sx_service_token* token, uint16_t event,
                           std::unique_ptr<CallbackNode> node) {
    std::lock_guard<std::mutex> lock(mu);
    const auto tok = reinterpret_cast<uintptr_t>(token);
    // Pre-create the per-token retired bucket so `noexcept` unsubscribe never
    // needs to allocate a map node.
    auto& retired_head = token_retired[tok];
    auto& slot = subscriptions[TokenMemberKey{tok, event}];
    if (slot) {
      push_chain(retired_head, std::move(slot));
    }
    slot = std::move(node);
  }

  void retire_subscription(sx_service_token* token, uint16_t event) noexcept {
    std::lock_guard<std::mutex> lock(mu);
    const auto tok = reinterpret_cast<uintptr_t>(token);
    auto it = subscriptions.find(TokenMemberKey{tok, event});
    if (it == subscriptions.end()) {
      return;
    }
    auto node = std::move(it->second);
    subscriptions.erase(it);
    auto rit = token_retired.find(tok);
    if (rit != token_retired.end()) {
      push_chain(rit->second, std::move(node));
    } else {
      push_chain(app_retired, std::move(node));
    }
  }

  void insert_watch(sx_watch_id id, std::unique_ptr<CallbackNode> node) {
    std::lock_guard<std::mutex> lock(mu);
    auto& slot = watches[id];
    if (slot) {
      push_chain(app_retired, std::move(slot));
    }
    slot = std::move(node);
  }

  void retire_watch(sx_watch_id id) noexcept {
    std::lock_guard<std::mutex> lock(mu);
    auto it = watches.find(id);
    if (it != watches.end()) {
      push_chain(app_retired, std::move(it->second));
      watches.erase(it);
    }
  }

  void reclaim_token(sx_service_token* token) noexcept {
    std::unique_ptr<CallbackNode> trash;
    {
      std::lock_guard<std::mutex> lock(mu);
      extract_token_nodes_locked(reinterpret_cast<uintptr_t>(token), trash);
    }
    destroy_chain(std::move(trash));
  }

  void retire_token(sx_service_token* token) noexcept {
    std::lock_guard<std::mutex> lock(mu);
    extract_token_nodes_locked(reinterpret_cast<uintptr_t>(token), app_retired);
  }

  void clear() noexcept {
    std::map<RequestHandlerKey, std::unique_ptr<CallbackNode>> rh;
    std::map<FieldKey, std::unique_ptr<CallbackNode>> fs;
    std::map<TokenMemberKey, std::unique_ptr<CallbackNode>> mr;
    std::map<TokenMemberKey, std::unique_ptr<CallbackNode>> subs;
    std::map<uintptr_t, std::unique_ptr<CallbackNode>> tr;
    std::map<sx_watch_id, std::unique_ptr<CallbackNode>> ws;
    std::unique_ptr<CallbackNode> dl;
    std::unique_ptr<CallbackNode> ar;
    std::unordered_set<CallbackNode*> os;
    {
      std::lock_guard<std::mutex> lock(mu);
      rh.swap(request_handlers);
      fs.swap(field_setters);
      mr.swap(result_handlers);
      subs.swap(subscriptions);
      tr.swap(token_retired);
      ws.swap(watches);
      dl = std::move(data_loss);
      ar = std::move(app_retired);
      os.swap(oneshot);
    }
    rh.clear();
    fs.clear();
    mr.clear();
    subs.clear();
    for (auto& kv : tr) {
      destroy_chain(std::move(kv.second));
    }
    tr.clear();
    ws.clear();
    destroy_chain(std::move(dl));
    destroy_chain(std::move(ar));
    for (CallbackNode* node : os) {
      delete node;
    }
  }

  ~CallbackRegistry() { clear(); }

 private:
  void extract_token_nodes_locked(uintptr_t tok,
                                  std::unique_ptr<CallbackNode>& dst) noexcept {
    auto extract_range =
        [&](std::map<TokenMemberKey, std::unique_ptr<CallbackNode>>& map) {
          auto it = map.lower_bound(TokenMemberKey{tok, 0});
          while (it != map.end() && it->first.token == tok) {
            push_chain(dst, std::move(it->second));
            it = map.erase(it);
          }
        };
    extract_range(subscriptions);
    extract_range(result_handlers);
    auto rit = token_retired.find(tok);
    if (rit != token_retired.end()) {
      splice_chain(dst, std::move(rit->second));
      token_retired.erase(rit);
    }
  }
};

template <typename Fn>
struct PersistentBox final : CallbackNode {
  Fn fn;
  explicit PersistentBox(Fn f) : fn(std::move(f)) {}
};

struct SubscribeBox final : CallbackNode {
  std::function<void(const sx_event_notification&)> on_event;
  std::function<void(const sx_subscription_status&)> on_status;
  SubscribeBox(std::function<void(const sx_event_notification&)> ev,
               std::function<void(const sx_subscription_status&)> st)
      : on_event(std::move(ev)), on_status(std::move(st)) {}
};

template <typename Fn>
struct OneShotBox final : CallbackNode {
  CallbackRegistry* registry;
  Fn fn;
  OneShotBox(CallbackRegistry* reg, Fn f) : registry(reg), fn(std::move(f)) {}
};

}  // namespace detail

/// Move-only RAII wrapper for an owned or retained `sx_service_token`.
/// Must be destroyed (or explicitly released) before its owning `Application`.
class ServiceToken {
 public:
  ServiceToken() noexcept = default;
  ServiceToken(sx_app* app, sx_service_token* token,
               std::weak_ptr<detail::CallbackRegistry> registry = {}) noexcept
      : app_(app), token_(token), registry_(std::move(registry)) {}

  ServiceToken(const ServiceToken&) = delete;
  ServiceToken& operator=(const ServiceToken&) = delete;

  ServiceToken(ServiceToken&& other) noexcept
      : app_(std::exchange(other.app_, nullptr)),
        token_(std::exchange(other.token_, nullptr)),
        registry_(std::move(other.registry_)) {}
  ServiceToken& operator=(ServiceToken&& other) noexcept {
    if (this != &other) {
      (void)release();
      app_ = std::exchange(other.app_, nullptr);
      token_ = std::exchange(other.token_, nullptr);
      registry_ = std::move(other.registry_);
    }
    return *this;
  }

  ~ServiceToken() noexcept { (void)release(); }

  bool valid() const noexcept { return app_ != nullptr && token_ != nullptr; }
  explicit operator bool() const noexcept { return valid(); }
  sx_service_token* raw() const noexcept { return token_; }

  sx_result drain(uint64_t timeout_ms) noexcept {
    if (!valid()) {
      return SX_ALREADY_RELEASED;
    }
    const auto rc = static_cast<sx_result>(
        sx_app_drain_service_callbacks(app_, token_, timeout_ms));
    if (rc == SX_OK) {
      if (auto reg = registry_.lock()) {
        reg->reclaim_token(token_);
      }
    }
    return rc;
  }

  Result<sx_method_path_status> method_path(uint16_t method) const noexcept {
    if (!valid()) {
      return Result<sx_method_path_status>::err(SX_ALREADY_RELEASED);
    }
    sx_method_path_status status{};
    const auto rc =
        static_cast<sx_result>(sx_app_method_path(app_, token_, method, &status));
    if (rc != SX_OK) {
      return Result<sx_method_path_status>::err(rc);
    }
    return Result<sx_method_path_status>::ok(status);
  }

  Result<sx_event_path_status> event_path(uint16_t event) const noexcept {
    if (!valid()) {
      return Result<sx_event_path_status>::err(SX_ALREADY_RELEASED);
    }
    sx_event_path_status status{};
    const auto rc =
        static_cast<sx_result>(sx_app_event_path(app_, token_, event, &status));
    if (rc != SX_OK) {
      return Result<sx_event_path_status>::err(rc);
    }
    return Result<sx_event_path_status>::ok(status);
  }

  sx_result release() noexcept {
    if (!valid()) {
      return SX_OK;
    }
    sx_app* a = std::exchange(app_, nullptr);
    sx_service_token* t = std::exchange(token_, nullptr);
    auto reg_weak = std::move(registry_);
    const auto rc = static_cast<sx_result>(sx_app_release_service(a, t));
    if (rc == SX_OK) {
      if (auto reg = reg_weak.lock()) {
        reg->retire_token(t);
      }
    }
    return rc;
  }

 private:
  sx_app* app_ = nullptr;
  sx_service_token* token_ = nullptr;
  std::weak_ptr<detail::CallbackRegistry> registry_;
};

/// Move-only RAII guard for a `watch_service` registration.
class WatchGuard {
 public:
  WatchGuard() noexcept = default;
  WatchGuard(sx_app* app, sx_watch_id id,
             std::weak_ptr<detail::CallbackRegistry> registry = {}) noexcept
      : app_(app), id_(id), active_(true), registry_(std::move(registry)) {}

  WatchGuard(const WatchGuard&) = delete;
  WatchGuard& operator=(const WatchGuard&) = delete;

  WatchGuard(WatchGuard&& other) noexcept
      : app_(std::exchange(other.app_, nullptr)),
        id_(std::exchange(other.id_, 0)),
        active_(std::exchange(other.active_, false)),
        registry_(std::move(other.registry_)) {}
  WatchGuard& operator=(WatchGuard&& other) noexcept {
    if (this != &other) {
      (void)stop();
      app_ = std::exchange(other.app_, nullptr);
      id_ = std::exchange(other.id_, 0);
      active_ = std::exchange(other.active_, false);
      registry_ = std::move(other.registry_);
    }
    return *this;
  }

  ~WatchGuard() noexcept { (void)stop(); }

  bool active() const noexcept { return active_ && app_ != nullptr; }
  sx_watch_id id() const noexcept { return id_; }

  sx_result stop() noexcept {
    if (!active_ || app_ == nullptr) {
      return SX_OK;
    }
    active_ = false;
    sx_app* a = std::exchange(app_, nullptr);
    sx_watch_id w = std::exchange(id_, 0);
    auto reg_weak = std::move(registry_);
    const auto rc = static_cast<sx_result>(sx_app_stop_watch_service(a, w));
    if (rc == SX_OK) {
      if (auto reg = reg_weak.lock()) {
        reg->retire_watch(w);
      }
    }
    return rc;
  }

 private:
  sx_app* app_ = nullptr;
  sx_watch_id id_ = 0;
  bool active_ = false;
  std::weak_ptr<detail::CallbackRegistry> registry_;
};

/// Move-only RAII guard for an active event subscription on a `ServiceToken`.
/// Must be destroyed (or unsubscribed) before the `ServiceToken` is released.
class SubscriptionGuard {
 public:
  SubscriptionGuard() noexcept = default;
  SubscriptionGuard(
      sx_app* app, sx_service_token* token, uint16_t event,
      std::weak_ptr<detail::CallbackRegistry> registry = {}) noexcept
      : app_(app),
        token_(token),
        event_(event),
        active_(true),
        registry_(std::move(registry)) {}

  SubscriptionGuard(const SubscriptionGuard&) = delete;
  SubscriptionGuard& operator=(const SubscriptionGuard&) = delete;

  SubscriptionGuard(SubscriptionGuard&& other) noexcept
      : app_(std::exchange(other.app_, nullptr)),
        token_(std::exchange(other.token_, nullptr)),
        event_(std::exchange(other.event_, 0)),
        active_(std::exchange(other.active_, false)),
        registry_(std::move(other.registry_)) {}
  SubscriptionGuard& operator=(SubscriptionGuard&& other) noexcept {
    if (this != &other) {
      (void)unsubscribe();
      app_ = std::exchange(other.app_, nullptr);
      token_ = std::exchange(other.token_, nullptr);
      event_ = std::exchange(other.event_, 0);
      active_ = std::exchange(other.active_, false);
      registry_ = std::move(other.registry_);
    }
    return *this;
  }

  ~SubscriptionGuard() noexcept { (void)unsubscribe(); }

  bool active() const noexcept {
    return active_ && app_ != nullptr && token_ != nullptr;
  }

  sx_result wait_active(uint64_t timeout_ms) noexcept {
    if (!active()) {
      return SX_ALREADY_RELEASED;
    }
    return static_cast<sx_result>(
        sx_app_subscribe_wait_active(app_, token_, event_, timeout_ms));
  }

  sx_result unsubscribe() noexcept {
    if (!active()) {
      return SX_OK;
    }
    active_ = false;
    sx_app* a = std::exchange(app_, nullptr);
    sx_service_token* t = std::exchange(token_, nullptr);
    uint16_t e = std::exchange(event_, 0);
    auto reg_weak = std::move(registry_);
    const auto rc = static_cast<sx_result>(sx_app_unsubscribe(a, t, e));
    if (rc == SX_OK) {
      if (auto reg = reg_weak.lock()) {
        reg->retire_subscription(t, e);
      }
    }
    return rc;
  }

 private:
  sx_app* app_ = nullptr;
  sx_service_token* token_ = nullptr;
  uint16_t event_ = 0;
  bool active_ = false;
  std::weak_ptr<detail::CallbackRegistry> registry_;
};

/// Move-only RAII wrapper for a connected `sx_app` instance.
///
/// Callback thunks are retained in an internal heap registry so moving an
/// `Application` never invalidates `void* user` pointers, and all persistent or
/// unexecuted one-shot thunks are freed automatically once `deinit()` succeeds.
class Application {
 public:
  using RequestCallback =
      std::function<void(const sx_app_request&, ResponseBuilder&)>;
  using MethodResultCallback = std::function<void(const sx_app_result&)>;
  using EventCallback = std::function<void(const sx_event_notification&)>;
  using AvailabilityCallback =
      std::function<void(const sx_service_availability&)>;
  using SubscriptionCallback =
      std::function<void(const sx_subscription_status&)>;
  using CompletionCallback = std::function<void(sx_result)>;
  using DataLossCallback = std::function<void(uint64_t)>;

  Application() noexcept = default;

  Application(const Application&) = delete;
  Application& operator=(const Application&) = delete;

  Application(Application&& other) noexcept
      : app_(std::exchange(other.app_, nullptr)),
        registry_(std::move(other.registry_)) {}
  Application& operator=(Application&& other) noexcept {
    if (this != &other) {
      (void)deinit();
      app_ = std::exchange(other.app_, nullptr);
      registry_ = std::move(other.registry_);
    }
    return *this;
  }

  ~Application() noexcept { (void)deinit(); }

  static Result<Application> connect(std::string_view socket_path,
                                     std::string_view name,
                                     std::string_view config_toml) {
    sx_app* raw = nullptr;
    const auto rc = static_cast<sx_result>(sx_app_connect(
        reinterpret_cast<const uint8_t*>(socket_path.data()),
        socket_path.size(), reinterpret_cast<const uint8_t*>(name.data()),
        name.size(), reinterpret_cast<const uint8_t*>(config_toml.data()),
        config_toml.size(), &raw));
    if (rc != SX_OK) {
      return Result<Application>::err(rc);
    }
    return Result<Application>::ok(Application(raw));
  }

  bool valid() const noexcept { return app_ != nullptr; }
  explicit operator bool() const noexcept { return valid(); }
  sx_app* raw() const noexcept { return app_; }

  /// Blocks and drains accepted completions/active callbacks. On `SX_TIMEOUT`
  /// the handle and callback registry remain alive for retry.
  sx_result deinit() noexcept {
    if (!app_) {
      return SX_OK;
    }
    const auto rc = static_cast<sx_result>(sx_app_deinit(app_));
    if (rc == SX_OK) {
      app_ = nullptr;
      if (registry_) {
        registry_->clear();
      }
    }
    return rc;
  }

  Result<bool> is_connected() const noexcept {
    if (!app_) {
      return Result<bool>::err(SX_ALREADY_RELEASED);
    }
    int32_t connected = 0;
    const auto rc =
        static_cast<sx_result>(sx_app_is_connected(app_, &connected));
    if (rc != SX_OK) {
      return Result<bool>::err(rc);
    }
    return Result<bool>::ok(connected != 0);
  }

  Result<sx_control_state> control_state() const noexcept {
    if (!app_) {
      return Result<sx_control_state>::err(SX_ALREADY_RELEASED);
    }
    int32_t state = 0;
    const auto rc = static_cast<sx_result>(sx_app_control_state(app_, &state));
    if (rc != SX_OK) {
      return Result<sx_control_state>::err(rc);
    }
    return Result<sx_control_state>::ok(static_cast<sx_control_state>(state));
  }

  sx_result set_data_loss_handler(DataLossCallback handler) {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    if (!handler) {
      return static_cast<sx_result>(
          sx_app_set_data_loss_handler(app_, nullptr, nullptr));
    }
    using Box = detail::PersistentBox<DataLossCallback>;
    auto box = std::make_unique<Box>(std::move(handler));
    const auto rc = static_cast<sx_result>(sx_app_set_data_loss_handler(
        app_,
        [](void* user, uint64_t lost) {
          static_cast<Box*>(user)->fn(lost);
        },
        box.get()));
    if (rc == SX_OK) {
      registry_->set_data_loss(std::move(box));
    }
    return rc;
  }

  sx_result register_request_handler(sx_service_id service, uint32_t method,
                                     RequestCallback handler) {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    if (!handler) {
      return SX_INVALID_ARGUMENT;
    }
    using Box = detail::PersistentBox<RequestCallback>;
    auto box = std::make_unique<Box>(std::move(handler));
    const auto rc = static_cast<sx_result>(sx_app_register_request_handler(
        app_, service, method,
        [](void* user, const sx_app_request* req, sx_response* resp) {
          ResponseBuilder builder(resp);
          static_cast<Box*>(user)->fn(*req, builder);
        },
        box.get()));
    if (rc == SX_OK) {
      registry_->insert_request_handler(
          detail::RequestHandlerKey{detail::ServiceKey::from(service), method},
          std::move(box));
    }
    return rc;
  }

  sx_result unregister_request_handler(sx_service_id service,
                                       uint32_t method) noexcept {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    const auto rc = static_cast<sx_result>(
        sx_app_unregister_request_handler(app_, service, method));
    if (rc == SX_OK && registry_) {
      registry_->erase_request_handler(
          detail::RequestHandlerKey{detail::ServiceKey::from(service), method});
    }
    return rc;
  }

  sx_result register_field(sx_service_id service, sx_field_accessors accessors,
                           std::optional<ByteView> initial = std::nullopt,
                           RequestCallback setter = {}) {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    using Box = detail::PersistentBox<RequestCallback>;
    std::unique_ptr<Box> box;
    sx_request_handler c_setter = nullptr;
    void* user = nullptr;
    if (setter) {
      box = std::make_unique<Box>(std::move(setter));
      c_setter = [](void* u, const sx_app_request* req, sx_response* resp) {
        ResponseBuilder builder(resp);
        static_cast<Box*>(u)->fn(*req, builder);
      };
      user = box.get();
    }
    const auto rc = static_cast<sx_result>(sx_app_register_field(
        app_, service, accessors, initial.has_value() ? 1 : 0,
        initial ? initial->data() : nullptr, initial ? initial->size() : 0,
        c_setter, user));
    if (rc == SX_OK && box) {
      registry_->insert_field_setter(detail::FieldKey::from(service, accessors),
                                     std::move(box));
    }
    return rc;
  }

  sx_result unregister_field(sx_service_id service,
                             sx_field_accessors accessors) noexcept {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    const auto rc = static_cast<sx_result>(
        sx_app_unregister_field(app_, service, accessors));
    if (rc == SX_OK && registry_) {
      registry_->erase_field_setter(detail::FieldKey::from(service, accessors));
    }
    return rc;
  }

  sx_result offer_service(sx_service_id service) noexcept {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    return static_cast<sx_result>(sx_app_offer_service(app_, service));
  }

  sx_result stop_offer_service(sx_service_id service) noexcept {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    return static_cast<sx_result>(sx_app_stop_offer_service(app_, service));
  }

  sx_result publish_event(sx_service_id service, uint16_t event,
                          ByteView payload,
                          CompletionCallback on_complete = {}) {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    if (!on_complete) {
      return static_cast<sx_result>(sx_app_publish_event(
          app_, service, event, payload.data(), payload.size(), nullptr,
          nullptr));
    }
    using Box = detail::OneShotBox<CompletionCallback>;
    auto* box = new Box(registry_.get(), std::move(on_complete));
    registry_->track_oneshot(box);
    const auto rc = static_cast<sx_result>(sx_app_publish_event(
        app_, service, event, payload.data(), payload.size(),
        [](void* user, sx_result result) {
          auto* b = static_cast<Box*>(user);
          if (b->registry->detach_oneshot(b)) {
            b->fn(result);
            delete b;
          }
        },
        box));
    if (rc != SX_OK && registry_->detach_oneshot(box)) {
      delete box;
    }
    return rc;
  }

  sx_result publish_field(sx_service_id service, sx_field_accessors accessors,
                          ByteView payload,
                          CompletionCallback on_complete = {}) {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    if (!on_complete) {
      return static_cast<sx_result>(sx_app_publish_field(
          app_, service, accessors, payload.data(), payload.size(), nullptr,
          nullptr));
    }
    using Box = detail::OneShotBox<CompletionCallback>;
    auto* box = new Box(registry_.get(), std::move(on_complete));
    registry_->track_oneshot(box);
    const auto rc = static_cast<sx_result>(sx_app_publish_field(
        app_, service, accessors, payload.data(), payload.size(),
        [](void* user, sx_result result) {
          auto* b = static_cast<Box*>(user);
          if (b->registry->detach_oneshot(b)) {
            b->fn(result);
            delete b;
          }
        },
        box));
    if (rc != SX_OK && registry_->detach_oneshot(box)) {
      delete box;
    }
    return rc;
  }

  Result<WatchGuard> watch_service(sx_service_match match,
                                   AvailabilityCallback handler) {
    if (!app_) {
      return Result<WatchGuard>::err(SX_ALREADY_RELEASED);
    }
    if (!handler) {
      return Result<WatchGuard>::err(SX_INVALID_ARGUMENT);
    }
    using Box = detail::PersistentBox<AvailabilityCallback>;
    auto box = std::make_unique<Box>(std::move(handler));
    sx_watch_id watch_id = 0;
    const auto rc = static_cast<sx_result>(sx_app_watch_service(
        app_, match,
        [](void* user, const sx_service_availability* avail) {
          static_cast<Box*>(user)->fn(*avail);
        },
        box.get(), &watch_id));
    if (rc != SX_OK) {
      return Result<WatchGuard>::err(rc);
    }
    registry_->insert_watch(watch_id, std::move(box));
    return Result<WatchGuard>::ok(WatchGuard(app_, watch_id, registry_));
  }

  Result<ServiceToken> resolve_service(sx_service_match match,
                                       uint64_t timeout_ms) noexcept {
    if (!app_) {
      return Result<ServiceToken>::err(SX_ALREADY_RELEASED);
    }
    sx_service_token* out = nullptr;
    const auto rc = static_cast<sx_result>(
        sx_app_resolve_service(app_, match, timeout_ms, &out));
    if (rc != SX_OK) {
      return Result<ServiceToken>::err(rc);
    }
    return Result<ServiceToken>::ok(ServiceToken(app_, out, registry_));
  }

  Result<ServiceToken> retain_service_token(
      sx_service_token* borrowed) noexcept {
    if (!app_) {
      return Result<ServiceToken>::err(SX_ALREADY_RELEASED);
    }
    sx_service_token* out = nullptr;
    const auto rc = static_cast<sx_result>(
        sx_app_retain_service_token(app_, borrowed, &out));
    if (rc != SX_OK) {
      return Result<ServiceToken>::err(rc);
    }
    return Result<ServiceToken>::ok(ServiceToken(app_, out, registry_));
  }

  Result<uint64_t> call(const ServiceToken& token, uint16_t method,
                        ByteView payload, uint64_t timeout_ms,
                        MethodResultCallback on_result) {
    if (!app_ || !token.valid()) {
      return Result<uint64_t>::err(SX_ALREADY_RELEASED);
    }
    if (!on_result) {
      return Result<uint64_t>::err(SX_INVALID_ARGUMENT);
    }
    using Box = detail::OneShotBox<MethodResultCallback>;
    auto* box = new Box(registry_.get(), std::move(on_result));
    registry_->track_oneshot(box);
    uint64_t req_id = 0;
    const auto rc = static_cast<sx_result>(sx_app_call(
        app_, token.raw(), method, payload.data(), payload.size(), timeout_ms,
        [](void* user, const sx_app_result* res) {
          auto* b = static_cast<Box*>(user);
          if (b->registry->detach_oneshot(b)) {
            b->fn(*res);
            delete b;
          }
        },
        box, &req_id));
    if (rc != SX_OK) {
      if (registry_->detach_oneshot(box)) {
        delete box;
      }
      return Result<uint64_t>::err(rc);
    }
    return Result<uint64_t>::ok(req_id);
  }

  Result<uint64_t> call_with(const ServiceToken& token, uint16_t method,
                             ByteView payload, uint64_t timeout_ms,
                             uint64_t context,
                             MethodResultCallback on_result = {}) {
    if (!app_ || !token.valid()) {
      return Result<uint64_t>::err(SX_ALREADY_RELEASED);
    }
    uint64_t req_id = 0;
    if (!on_result) {
      const auto rc = static_cast<sx_result>(sx_app_call_with(
          app_, token.raw(), method, payload.data(), payload.size(), timeout_ms,
          context, nullptr, nullptr, &req_id));
      if (rc != SX_OK) {
        return Result<uint64_t>::err(rc);
      }
      return Result<uint64_t>::ok(req_id);
    }
    using Box = detail::OneShotBox<MethodResultCallback>;
    auto* box = new Box(registry_.get(), std::move(on_result));
    registry_->track_oneshot(box);
    const auto rc = static_cast<sx_result>(sx_app_call_with(
        app_, token.raw(), method, payload.data(), payload.size(), timeout_ms,
        context,
        [](void* user, const sx_app_result* res) {
          auto* b = static_cast<Box*>(user);
          if (b->registry->detach_oneshot(b)) {
            b->fn(*res);
            delete b;
          }
        },
        box, &req_id));
    if (rc != SX_OK) {
      if (registry_->detach_oneshot(box)) {
        delete box;
      }
      return Result<uint64_t>::err(rc);
    }
    return Result<uint64_t>::ok(req_id);
  }

  Result<uint64_t> post(const ServiceToken& token, uint16_t method,
                        ByteView payload, uint64_t timeout_ms,
                        CompletionCallback on_complete = {}) {
    if (!app_ || !token.valid()) {
      return Result<uint64_t>::err(SX_ALREADY_RELEASED);
    }
    uint64_t req_id = 0;
    if (!on_complete) {
      const auto rc = static_cast<sx_result>(sx_app_post(
          app_, token.raw(), method, payload.data(), payload.size(), timeout_ms,
          nullptr, nullptr, &req_id));
      if (rc != SX_OK) {
        return Result<uint64_t>::err(rc);
      }
      return Result<uint64_t>::ok(req_id);
    }
    using Box = detail::OneShotBox<CompletionCallback>;
    auto* box = new Box(registry_.get(), std::move(on_complete));
    registry_->track_oneshot(box);
    const auto rc = static_cast<sx_result>(sx_app_post(
        app_, token.raw(), method, payload.data(), payload.size(), timeout_ms,
        [](void* user, sx_result result) {
          auto* b = static_cast<Box*>(user);
          if (b->registry->detach_oneshot(b)) {
            b->fn(result);
            delete b;
          }
        },
        box, &req_id));
    if (rc != SX_OK) {
      if (registry_->detach_oneshot(box)) {
        delete box;
      }
      return Result<uint64_t>::err(rc);
    }
    return Result<uint64_t>::ok(req_id);
  }

  sx_result register_method_result_handler(const ServiceToken& token,
                                           uint16_t method,
                                           MethodResultCallback handler) {
    if (!app_ || !token.valid()) {
      return SX_ALREADY_RELEASED;
    }
    if (!handler) {
      return SX_INVALID_ARGUMENT;
    }
    using Box = detail::PersistentBox<MethodResultCallback>;
    auto box = std::make_unique<Box>(std::move(handler));
    const auto rc = static_cast<sx_result>(sx_app_register_method_result_handler(
        app_, token.raw(), method,
        [](void* user, const sx_app_result* res) {
          static_cast<Box*>(user)->fn(*res);
        },
        box.get()));
    if (rc == SX_OK) {
      registry_->insert_result_handler(token.raw(), method, std::move(box));
    }
    return rc;
  }

  sx_result unregister_method_result_handler(const ServiceToken& token,
                                             uint16_t method) noexcept {
    if (!app_ || !token.valid()) {
      return SX_ALREADY_RELEASED;
    }
    const auto rc = static_cast<sx_result>(
        sx_app_unregister_method_result_handler(app_, token.raw(), method));
    if (rc == SX_OK && registry_) {
      registry_->erase_result_handler(token.raw(), method);
    }
    return rc;
  }

  sx_result cancel_request(uint64_t request_id) noexcept {
    if (!app_) {
      return SX_ALREADY_RELEASED;
    }
    return static_cast<sx_result>(sx_app_cancel_request(app_, request_id));
  }

  Result<SubscriptionGuard> subscribe(const ServiceToken& token, uint16_t event,
                                      EventCallback on_event,
                                      SubscriptionCallback on_status = {}) {
    if (!app_ || !token.valid()) {
      return Result<SubscriptionGuard>::err(SX_ALREADY_RELEASED);
    }
    if (!on_event) {
      return Result<SubscriptionGuard>::err(SX_INVALID_ARGUMENT);
    }
    auto box = std::make_unique<detail::SubscribeBox>(std::move(on_event),
                                                      std::move(on_status));
    const auto rc = static_cast<sx_result>(sx_app_subscribe(
        app_, token.raw(), event,
        [](void* user, const sx_event_notification* ev) {
          static_cast<detail::SubscribeBox*>(user)->on_event(*ev);
        },
        [](void* user, const sx_subscription_status* st) {
          auto* b = static_cast<detail::SubscribeBox*>(user);
          if (b->on_status) {
            b->on_status(*st);
          }
        },
        box.get()));
    if (rc != SX_OK) {
      return Result<SubscriptionGuard>::err(rc);
    }
    registry_->insert_subscription(token.raw(), event, std::move(box));
    return Result<SubscriptionGuard>::ok(
        SubscriptionGuard(app_, token.raw(), event, registry_));
  }

 private:
  explicit Application(sx_app* app)
      : app_(app), registry_(std::make_shared<detail::CallbackRegistry>()) {}

  sx_app* app_ = nullptr;
  std::shared_ptr<detail::CallbackRegistry> registry_;
};

/// Process-wide embedding hooks wrapping `sx_set_*` C99 functions.
namespace hooks {

inline sx_result set_thread_start_hook(sx_thread_start_handler handler,
                                       void* user = nullptr) noexcept {
  return static_cast<sx_result>(sx_set_thread_start_hook(handler, user));
}

inline sx_result set_log_handler(sx_log_handler handler,
                                 void* user = nullptr) noexcept {
  return static_cast<sx_result>(sx_set_log_handler(handler, user));
}

inline sx_result set_log_file(std::string_view path, uint64_t max_bytes,
                              uint8_t keep_files) noexcept {
  return static_cast<sx_result>(sx_set_log_file(
      reinterpret_cast<const uint8_t*>(path.data()), path.size(), max_bytes,
      keep_files));
}

inline sx_result set_log_level(sx_log_level level) noexcept {
  return static_cast<sx_result>(sx_set_log_level(level));
}

inline sx_result set_log_filter(std::string_view spec) noexcept {
  return static_cast<sx_result>(sx_set_log_filter(
      reinterpret_cast<const uint8_t*>(spec.data()), spec.size()));
}

inline sx_result set_log_rate_limit(std::string_view spec) noexcept {
  return static_cast<sx_result>(sx_set_log_rate_limit(
      reinterpret_cast<const uint8_t*>(spec.data()), spec.size()));
}

}  // namespace hooks

}  // namespace someipx

#endif  // SOMEIPX_APPLICATION_HPP
