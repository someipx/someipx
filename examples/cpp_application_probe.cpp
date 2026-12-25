// End-to-end validation example for the zero-dependency C++17 RAII wrapper
// (`someipx.hpp`), built with `-fno-exceptions -Wall -Wextra -Werror`.
#include "someipx.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string read_file(const char* path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::fprintf(stderr, "cannot open config file: %s\n", path);
    std::exit(2);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void require(bool cond, const char* msg) {
  if (!cond) {
    std::fprintf(stderr, "FAIL cpp_application_probe: %s\n", msg);
    std::exit(1);
  }
}

struct SyncFlag {
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  std::vector<uint8_t> data;
  sx_result err = SX_OK;
  sx_return_code rc = SX_RETURN_OK;
  sx_response_kind kind = SX_RESPONSE;

  void signal(sx_result e = SX_OK, sx_response_kind k = SX_RESPONSE,
              sx_return_code r = SX_RETURN_OK, const uint8_t* ptr = nullptr,
              size_t len = 0) {
    {
      std::lock_guard<std::mutex> lock(mu);
      err = e;
      kind = k;
      rc = r;
      if (ptr && len > 0) {
        data.assign(ptr, ptr + len);
      } else {
        data.clear();
      }
      done = true;
    }
    cv.notify_all();
  }

  bool wait_ms(int ms) {
    std::unique_lock<std::mutex> lock(mu);
    return cv.wait_for(lock, std::chrono::milliseconds(ms),
                       [&] { return done; });
  }
};

}  // namespace

int main(int argc, char** argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: %s SOCKET CONFIG\n", argv[0]);
    return 2;
  }
  const std::string sock = argv[1];
  const std::string cfg = read_file(argv[2]);

  auto prov_res = someipx::Application::connect(sock, "cpp-provider", cfg);
  require(prov_res.ok(), "provider connect failed");
  someipx::Application provider = std::move(prov_res).take();

  auto cons_res = someipx::Application::connect(sock, "cpp-consumer", cfg);
  require(cons_res.ok(), "consumer connect failed");
  someipx::Application consumer = std::move(cons_res).take();

  auto connected = provider.is_connected();
  require(connected.ok() && connected.value(), "provider should be connected");

  const sx_service_id svc{4660, 1, 1, 0};
  const sx_field_accessors field{1, 1, 1, 2, 3, 32770};

  // Method 1 (ordinary RR): dispatches sync echo, deferred worker reply, or explicit SX_ERROR.
  std::thread deferred_worker;
  require(
      provider.register_request_handler(
          svc, 1,
          [&deferred_worker](const sx_app_request& req,
                             someipx::ResponseBuilder& resp) {
            if (req.len > 0 && req.data[0] == 'd') {
              auto deferred = resp.defer();
              require(deferred.ok(), "defer response");
              std::vector<uint8_t> copy(req.data, req.data + req.len);
              copy.push_back('!');
              someipx::DeferredResponse owned = std::move(deferred).take();
              deferred_worker = std::thread(
                  [d = std::move(owned), body = std::move(copy)]() mutable {
                    (void)d.complete(SX_RESPONSE, SX_RETURN_OK, body);
                  });
            } else if (req.len > 0 && req.data[0] == 'x') {
              const uint8_t detail[] = {'e', 'r', 'r'};
              (void)resp.set(SX_ERROR, static_cast<sx_return_code>(0x21),
                             someipx::ByteView(detail, sizeof(detail)));
            } else {
              (void)resp.set(SX_RESPONSE, SX_RETURN_OK,
                             someipx::ByteView(req.data, req.len));
            }
          }) == SX_OK,
      "register method 1");

  // Method 4 (fire-and-forget).
  SyncFlag ff_received;
  require(provider.register_request_handler(
              svc, 4,
              [&ff_received](const sx_app_request& req,
                             someipx::ResponseBuilder&) {
                ff_received.signal(SX_OK, SX_RESPONSE, SX_RETURN_OK, req.data,
                                   req.len);
              }) == SX_OK,
          "register method 4");

  // Field (getter=2, setter=3, notifier=32770) with initial value.
  const std::vector<uint8_t> initial_field{'v', '1'};
  require(provider.register_field(
              svc, field, someipx::ByteView(initial_field),
              [](const sx_app_request& req, someipx::ResponseBuilder& resp) {
                std::vector<uint8_t> normalized(req.data, req.data + req.len);
                normalized.push_back('+');
                (void)resp.set(SX_RESPONSE, SX_RETURN_OK, normalized);
              }) == SX_OK,
          "register field");

  require(provider.offer_service(svc) == SX_OK, "offer service");

  // Watch service and retain borrowed token via RAII ServiceToken.
  SyncFlag watch_seen;
  someipx::ServiceToken retained_token;
  sx_service_match match{};
  match.service_id = 4660;
  match.instance_id = 1;
  match.major = 1;
  match.instance_is_any = SX_INSTANCE_EXACT;
  match.minor_match = SX_MINOR_ANY;
  auto watch_res = consumer.watch_service(
      match, [&](const sx_service_availability& avail) {
        if (avail.kind == SX_SERVICE_AVAILABLE && !retained_token.valid()) {
          auto ret = consumer.retain_service_token(avail.token);
          if (ret.ok()) {
            retained_token = std::move(ret).take();
            watch_seen.signal();
          }
        }
      });
  require(watch_res.ok(), "watch_service");
  someipx::WatchGuard watch = std::move(watch_res).take();
  require(watch_seen.wait_ms(5000) && retained_token.valid(),
          "service availability & retained token");

  // 1. Synchronous RR echo.
  SyncFlag rr1;
  auto call1 = consumer.call(
      retained_token, 1, someipx::ByteView::from_string("echo-cpp"), 3000,
      [&rr1](const sx_app_result& res) {
        rr1.signal(res.error, res.response_kind, res.return_code, res.data,
                   res.len);
      });
  require(call1.ok() && rr1.wait_ms(3000), "method 1 sync RR");
  require(rr1.err == SX_OK && rr1.kind == SX_RESPONSE &&
              rr1.rc == SX_RETURN_OK &&
              someipx::ByteView(rr1.data).as_string_view() == "echo-cpp",
          "method 1 sync payload mismatch");

  // 2. Deferred RR reply.
  SyncFlag rr2;
  auto call2 = consumer.call(
      retained_token, 1, someipx::ByteView::from_string("defer-cpp"), 3000,
      [&rr2](const sx_app_result& res) {
        rr2.signal(res.error, res.response_kind, res.return_code, res.data,
                   res.len);
      });
  require(call2.ok() && rr2.wait_ms(3000), "method 1 deferred RR");
  if (deferred_worker.joinable()) {
    deferred_worker.join();
  }
  require(rr2.err == SX_OK &&
              someipx::ByteView(rr2.data).as_string_view() == "defer-cpp!",
          "method 1 deferred payload mismatch");

  // 3. Explicit ERROR reply preservation.
  SyncFlag rr3;
  auto call3 = consumer.call(
      retained_token, 1, someipx::ByteView::from_string("xerr"), 3000,
      [&rr3](const sx_app_result& res) {
        rr3.signal(res.error, res.response_kind, res.return_code, res.data,
                   res.len);
      });
  require(call3.ok() && rr3.wait_ms(3000), "method 1 error reply");
  require(rr3.err == SX_OK && rr3.kind == SX_ERROR &&
              rr3.rc == static_cast<sx_return_code>(0x21) &&
              someipx::ByteView(rr3.data).as_string_view() == "err",
          "method 1 error kind/code mismatch");

  // 4. Fire-and-forget post.
  SyncFlag ff_sent;
  auto post4 = consumer.post(
      retained_token, 4, someipx::ByteView::from_string("ff-msg"), 3000,
      [&ff_sent](sx_result r) { ff_sent.signal(r); });
  require(post4.ok() && ff_sent.wait_ms(3000) && ff_sent.err == SX_OK,
          "method 4 FF send");
  require(ff_received.wait_ms(3000) &&
              someipx::ByteView(ff_received.data).as_string_view() == "ff-msg",
          "method 4 FF delivery");

  // 5. Event subscribe + publish with RAII SubscriptionGuard and event_path transitions.
  auto invalid_ev_path = retained_token.event_path(1);
  require(invalid_ev_path.ok() &&
              invalid_ev_path.value().route == SX_ROUTE_UNAVAILABLE &&
              invalid_ev_path.value().reason == SX_UNAVAILABLE_INVALID_EVENT,
          "event_path rejects reserved/method ID");
  auto before_sub_path = retained_token.event_path(32769);
  require(before_sub_path.ok() &&
              before_sub_path.value().route == SX_ROUTE_UNAVAILABLE &&
              before_sub_path.value().reason == SX_UNAVAILABLE_NOT_SUBSCRIBED,
          "event_path before subscribe");

  SyncFlag ev_seen;
  SyncFlag ev_direct_seen;
  SyncFlag field_ev_seen;
  std::atomic<int> ev_count{0};
  {
    auto sub_res = consumer.subscribe(
        retained_token, 32769,
        [&](const sx_event_notification& ev) {
          const int seq = ev_count.fetch_add(1) + 1;
          if (seq == 1) {
            ev_seen.signal(SX_OK, SX_RESPONSE, SX_RETURN_OK, ev.data, ev.len);
          } else {
            ev_direct_seen.signal(SX_OK, SX_RESPONSE, SX_RETURN_OK, ev.data,
                                  ev.len);
          }
        });
    require(sub_res.ok(), "subscribe event 32769");
    someipx::SubscriptionGuard sub = std::move(sub_res).take();
    require(sub.wait_active(3000) == SX_OK, "subscribe wait_active");

    auto centralized_path = retained_token.event_path(32769);
    require(centralized_path.ok() &&
                centralized_path.value().route == SX_ROUTE_CENTRALIZED &&
                centralized_path.value().reason == SX_UNAVAILABLE_NONE,
            "event_path centralized before first provider publish");

    auto field_sub_res = consumer.subscribe(
        retained_token, field.notifier,
        [&field_ev_seen](const sx_event_notification& ev) {
          field_ev_seen.signal(SX_OK, SX_RESPONSE, SX_RETURN_OK, ev.data,
                               ev.len);
        });
    require(field_sub_res.ok(), "subscribe Field notifier 32770");
    someipx::SubscriptionGuard field_sub = std::move(field_sub_res).take();
    require(field_sub.wait_active(3000) == SX_OK,
            "Field notifier wait_active");
    require(field_ev_seen.wait_ms(3000) &&
                someipx::ByteView(field_ev_seen.data).as_string_view() == "v1",
            "Field notifier initial delivery");

    SyncFlag pub_done;
    require(provider.publish_event(svc, 32769,
                                   someipx::ByteView::from_string("ev-cpp"),
                                   [&pub_done](sx_result r) {
                                     pub_done.signal(r);
                                   }) == SX_OK,
            "publish event");
    require(pub_done.wait_ms(3000) && pub_done.err == SX_OK, "publish ack");
    require(ev_seen.wait_ms(3000) &&
                someipx::ByteView(ev_seen.data).as_string_view() == "ev-cpp",
            "event payload mismatch");

    sx_event_path_status cur_path{};
    for (int i = 0; i < 300; ++i) {
      auto polled = retained_token.event_path(32769);
      require(polled.ok(), "poll event_path");
      cur_path = polled.value();
      if (cur_path.route == SX_ROUTE_DIRECT_ONLINE) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    require(cur_path.route == SX_ROUTE_DIRECT_ONLINE &&
                cur_path.reason == SX_UNAVAILABLE_NONE,
            "ordinary subscribed event upgrades to direct online");

    auto field_path = retained_token.event_path(field.notifier);
    require(field_path.ok() &&
                field_path.value().route == SX_ROUTE_CENTRALIZED &&
                field_path.value().reason == SX_UNAVAILABLE_NONE,
            "Field notifier remains centralized alongside direct event");

    SyncFlag pub_direct_done;
    require(provider.publish_event(
                svc, 32769, someipx::ByteView::from_string("ev-cpp-direct"),
                [&pub_direct_done](sx_result r) {
                  pub_direct_done.signal(r);
                }) == SX_OK,
            "publish direct event");
    require(pub_direct_done.wait_ms(3000) && pub_direct_done.err == SX_OK,
            "direct publish ack");
    require(ev_direct_seen.wait_ms(3000) &&
                someipx::ByteView(ev_direct_seen.data).as_string_view() ==
                    "ev-cpp-direct",
            "direct event payload mismatch");
  }

  auto after_unsub_path = retained_token.event_path(32769);
  require(after_unsub_path.ok() &&
              after_unsub_path.value().route == SX_ROUTE_UNAVAILABLE &&
              after_unsub_path.value().reason == SX_UNAVAILABLE_NOT_SUBSCRIBED,
          "event_path after RAII SubscriptionGuard unsubscribe");

  // 6. Field Getter + Setter + readback.
  SyncFlag field_get;
  auto get_call = consumer.call(
      retained_token, field.getter, {}, 3000,
      [&field_get](const sx_app_result& res) {
        field_get.signal(res.error, res.response_kind, res.return_code,
                         res.data, res.len);
      });
  require(get_call.ok() && field_get.wait_ms(3000) &&
              someipx::ByteView(field_get.data).as_string_view() == "v1",
          "field getter initial value");

  SyncFlag field_set;
  auto set_call = consumer.call(
      retained_token, field.setter, someipx::ByteView::from_string("v2"), 3000,
      [&field_set](const sx_app_result& res) {
        field_set.signal(res.error, res.response_kind, res.return_code,
                         res.data, res.len);
      });
  require(set_call.ok() && field_set.wait_ms(3000) &&
              someipx::ByteView(field_set.data).as_string_view() == "v2+",
          "field setter normalized value");

  // Explicit clean teardown in reverse RAII order.
  require(watch.stop() == SX_OK, "watch stop");
  require(retained_token.drain(3000) == SX_OK, "token drain");
  require(retained_token.release() == SX_OK, "token release");
  auto released_ev_path = retained_token.event_path(32769);
  require(!released_ev_path.ok() &&
              released_ev_path.status() == SX_ALREADY_RELEASED,
          "released ServiceToken event_path returns SX_ALREADY_RELEASED");
  require(consumer.deinit() == SX_OK, "consumer deinit");
  require(provider.deinit() == SX_OK, "provider deinit");

  std::printf("PASS cpp_application_probe: C++17 RAII (-fno-exceptions) RR, deferred, FF, Error, Event, Field, teardown\n");
  return 0;
}
