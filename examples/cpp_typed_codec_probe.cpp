// End-to-end validation example for zero-dependency C++17 RAII SOME/IP typed
// codecs (`vehicle.hpp`) over `someipx.hpp`, built with
// `-std=c++17 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -Wpedantic`.
#include "someipx.hpp"
#include "idl/generated/vehicle.hpp"

#include <array>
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

void require(bool cond, const char* msg) {
  if (!cond) {
    std::fprintf(stderr, "FAIL cpp_typed_codec_probe: %s\n", msg);
    std::exit(3);
  }
}

std::string read_file(const char* path) {
  std::ifstream in(path, std::ios::binary);
  require(static_cast<bool>(in), "open config");
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void pause_ms(int ms) {
  std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

struct SyncFlag {
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  sx_result err = SX_OK;

  void signal(sx_result e = SX_OK) {
    {
      std::lock_guard<std::mutex> lock(mu);
      err = e;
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

constexpr std::array<uint8_t, 17> sample_vin() noexcept {
  return {'1', 'H', 'G', 'C', 'M', '8', '2', '6', '3',
          '3', 'A', '0', '0', '4', '3', '5', '2'};
}

vehicle::VehicleStatus sample_request_status() {
  return vehicle::VehicleStatus{
      88.5f,
      vehicle::GearPosition::Drive,
      sample_vin(),
      {0x01020304U, 0xAABBCCDDU},
      "chassis-ok",
  };
}

vehicle::VehicleStatus sample_response_status() {
  return vehicle::VehicleStatus{
      100.5f,
      vehicle::GearPosition::Neutral,
      sample_vin(),
      {0x01020304U, 0xAABBCCDDU, 0xDEADBEEFU},
      "ack-from-provider",
  };
}

vehicle::DiagnosticMeta sample_diag_meta() {
  return vehicle::DiagnosticMeta{
      0x4242U,
      std::string("ECU-\xE4\xB8\xAD\xE6\x8E\xA7-01"),
  };
}

void verify_local_codec_contracts() {
  using vehicle::CodecError;

  // 1. Sizing, fixed-buffer encode_into, BufferTooSmall, and exact byte counts.
  const vehicle::VehicleStatus req = sample_request_status();
  const auto vec_enc = req.encode();
  require(vec_enc.ok() && vec_enc.bytes_written() > 0U, "VehicleStatus encode");
  const auto dry_run = req.encode_into(nullptr, 0U);
  require(dry_run.ok() && dry_run.bytes_written == vec_enc.size(),
          "VehicleStatus dry-run size");
  std::vector<uint8_t> small_buf(vec_enc.size() - 1U, 0U);
  const auto too_small = req.encode_into(small_buf.data(), small_buf.size());
  require(!too_small.ok() && too_small.status() == CodecError::BufferTooSmall,
          "VehicleStatus BufferTooSmall");
  std::vector<uint8_t> exact_buf(vec_enc.size(), 0U);
  const auto exact_enc = req.encode_into(exact_buf.data(), exact_buf.size());
  require(exact_enc.ok() && exact_enc.bytes_written == vec_enc.size() &&
              exact_buf == vec_enc.bytes(),
          "VehicleStatus exact buffer encode");

  const auto req_dec = vehicle::VehicleStatus::decode(vec_enc.bytes());
  require(req_dec.ok() && req_dec.bytes_consumed() == vec_enc.size() &&
              *req_dec == req,
          "VehicleStatus roundtrip");

  // 2. Truncation, trailing bytes, max_elements bounds, and enum validation.
  for (size_t cut = 0U; cut < vec_enc.size(); ++cut) {
    const auto trunc = vehicle::VehicleStatus::decode(vec_enc.data(), cut);
    require(!trunc.ok() && trunc.status() == CodecError::Truncated,
            "VehicleStatus truncation rejected");
  }
  std::vector<uint8_t> trailing = vec_enc.bytes();
  trailing.push_back(0U);
  const auto trail_dec = vehicle::VehicleStatus::decode(trailing);
  require(!trail_dec.ok() && trail_dec.status() == CodecError::TrailingBytes,
          "VehicleStatus trailing bytes rejected");

  vehicle::VehicleStatus over_max = req;
  over_max.dtcs.assign(65U, 1U);
  require(over_max.encode().status() == CodecError::BoundsExceeded,
          "VehicleStatus max_elements bounds");

  const uint8_t bad_gear_wire[1] = {99U};
  const auto bad_gear_dec = vehicle::decode<vehicle::GearPosition>(
      bad_gear_wire, sizeof(bad_gear_wire));
  require(!bad_gear_dec.ok() && bad_gear_dec.status() == CodecError::InvalidEnum,
          "GearPosition invalid wire discriminant");
  const auto bad_gear_val = static_cast<vehicle::GearPosition>(99U);
  require(vehicle::encode(bad_gear_val).status() == CodecError::InvalidEnum,
          "GearPosition invalid in-memory discriminant");

  // 3. TLV optional present/omitted, unknown tag skipping, duplicate & missing tag rejection.
  const vehicle::DiagnosticMeta meta_some = sample_diag_meta();
  const auto meta_some_enc = meta_some.encode();
  require(meta_some_enc.ok(), "DiagnosticMeta optional present encode");
  const auto meta_some_dec =
      vehicle::DiagnosticMeta::decode(meta_some_enc.bytes());
  require(meta_some_dec.ok() && *meta_some_dec == meta_some,
          "DiagnosticMeta optional present roundtrip");

  const vehicle::DiagnosticMeta meta_none{0x1001U, std::nullopt};
  const auto meta_none_enc = meta_none.encode();
  require(meta_none_enc.ok(), "DiagnosticMeta optional omitted encode");
  const auto meta_none_dec =
      vehicle::DiagnosticMeta::decode(meta_none_enc.bytes());
  require(meta_none_dec.ok() && *meta_none_dec == meta_none,
          "DiagnosticMeta optional omitted roundtrip");

  // Unknown tag (wire_type=2 Bits32, data_id=99 -> 0x2063) + required tag (1: 0x5566).
  const uint8_t tlv_unknown[] = {0x00, 0x00, 0x00, 0x0A, 0x20, 0x63, 0x11,
                                 0x22, 0x33, 0x44, 0x10, 0x01, 0x55, 0x66};
  const auto unk_dec =
      vehicle::DiagnosticMeta::decode(tlv_unknown, sizeof(tlv_unknown));
  require(unk_dec.ok() && unk_dec->error_code == 0x5566U &&
              !unk_dec->ecu_name.has_value(),
          "DiagnosticMeta skips unknown TLV tag");

  // Duplicate required tag 1.
  const uint8_t tlv_dup[] = {0x00, 0x00, 0x00, 0x08, 0x10, 0x01,
                             0x55, 0x66, 0x10, 0x01, 0x55, 0x66};
  require(vehicle::DiagnosticMeta::decode(tlv_dup, sizeof(tlv_dup)).status() ==
              CodecError::DuplicateTlvTag,
          "DiagnosticMeta rejects duplicate TLV tag");

  // Missing required tag 1.
  const uint8_t tlv_missing[] = {0x00, 0x00, 0x00, 0x06, 0x20,
                                 0x63, 0x00, 0x00, 0x00, 0x00};
  require(
      vehicle::DiagnosticMeta::decode(tlv_missing, sizeof(tlv_missing)).status() ==
          CodecError::MissingTlvField,
      "DiagnosticMeta rejects missing required TLV tag");

  // Invalid UTF-16LE unpaired high surrogate (0xD800) inside optional tag 2.
  const uint8_t tlv_bad_utf16[] = {0x00, 0x00, 0x00, 0x0E, 0x10, 0x01,
                                   0x55, 0x66, 0x60, 0x02, 0x00, 0x06,
                                   0xFF, 0xFE, 0x00, 0xD8, 0x00, 0x00};
  require(vehicle::DiagnosticMeta::decode(tlv_bad_utf16, sizeof(tlv_bad_utf16))
                  .status() == CodecError::InvalidUtf16,
          "DiagnosticMeta rejects unpaired UTF-16 surrogate");

  // UTF-8 <-> UTF-16 helper check with BMP + supplementary plane codepoints.
  std::u16string u16;
  std::string u8_back;
  require(someipx::codec::utf8_to_utf16("A\xF0\x9F\x9A\x98Z", u16) ==
                  CodecError::Ok &&
              u16.size() == 4U,
          "utf8_to_utf16 surrogate pair");
  require(someipx::codec::utf16_to_utf8(u16, u8_back) == CodecError::Ok &&
              u8_back == "A\xF0\x9F\x9A\x98Z",
          "utf16_to_utf8 roundtrip");

  // 4. Union, bitfield, fixed UTF-16BE truncation, and aligned composite batch.
  const auto u_raw =
      vehicle::SensorPayload::make_raw_bytes({1U, 2U, 3U, 4U}).encode();
  require(u_raw.ok(), "SensorPayload RawBytes encode");
  std::vector<uint8_t> bad_sel = u_raw.bytes();
  bad_sel[5] = 77U;
  require(vehicle::SensorPayload::decode(bad_sel).status() ==
              CodecError::InvalidUnionSelector,
          "SensorPayload invalid selector rejected");

  const vehicle::DriveFlags flags{true, 5U, 0xA5U};
  const auto flags_enc = flags.encode();
  require(flags_enc.ok() &&
              flags_enc.bytes() == std::vector<uint8_t>({0x29U, 0xA5U}),
          "DriveFlags bitfield layout");
  require(vehicle::DriveFlags{true, 8U, 0xA5U}.encode().status() ==
              CodecError::BoundsExceeded,
          "DriveFlags bitfield overflow rejected");

  const auto fixed_enc =
      vehicle::FixedText{"A\xF0\x9F\x9A\x98X"}.encode();
  const std::vector<uint8_t> expected_fixed{0xFE, 0xFF, 0x00, 0x41, 0xD8,
                                            0x3D, 0xDE, 0x98, 0x00, 0x00};
  require(fixed_enc.ok() && fixed_enc.bytes() == expected_fixed,
          "FixedText UTF-16BE codepoint-safe truncation");

  const vehicle::SensorBatch batch{
      flags,
      {std::array<uint16_t, 2>{1U, 0x2345U},
       std::array<uint16_t, 2>{0xABCDU, 0U}},
      {{1U, 2U}, {}, {3U}},
      vehicle::SensorPayload::make_raw_bytes({1U, 2U, 0xFEU}),
      vehicle::DiagnosticMeta{0x5566U, std::nullopt},
  };
  const auto batch_enc = batch.encode();
  require(batch_enc.ok(), "SensorBatch encode");
  const auto batch_dec = vehicle::SensorBatch::decode(batch_enc.bytes());
  require(batch_dec.ok() && *batch_dec == batch, "SensorBatch roundtrip");
  require(someipx::codec::error_message(CodecError::Ok)[0] == 'o',
          "error_message table");
}

struct ProviderState {
  std::atomic<bool> bad{false};
  std::atomic<bool> ff_done{false};
};

void register_provider_handlers(someipx::Application& provider,
                                sx_service_id svc, sx_field_accessors field,
                                ProviderState& state) {
  require(
      provider.register_request_handler(
          svc, 1U,
          [&state](const sx_app_request& req, someipx::ResponseBuilder& resp) {
            const auto decoded =
                vehicle::VehicleStatus::decode(req.data, req.len);
            if (!decoded.ok()) {
              (void)resp.set(SX_ERROR, SX_RETURN_MALFORMED_MESSAGE);
              return;
            }
            if (*decoded != sample_request_status()) {
              state.bad.store(true);
              (void)resp.set(SX_ERROR, SX_RETURN_NOT_OK);
              return;
            }
            vehicle::VehicleStatus reply{
                decoded->speed_kph + 12.0f,
                vehicle::GearPosition::Neutral,
                decoded->vin,
                {decoded->dtcs[0], decoded->dtcs[1], 0xDEADBEEFU},
                "ack-from-provider",
            };
            const auto enc = reply.encode();
            if (!enc.ok() ||
                resp.set(SX_RESPONSE, SX_RETURN_OK,
                         someipx::ByteView(enc.bytes())) != SX_OK) {
              state.bad.store(true);
            }
          }) == SX_OK,
      "register method 1");

  require(
      provider.register_request_handler(
          svc, 4U,
          [&state](const sx_app_request& req, someipx::ResponseBuilder&) {
            const auto decoded =
                vehicle::DiagnosticMeta::decode(req.data, req.len);
            if (!decoded.ok() || *decoded != sample_diag_meta()) {
              state.bad.store(true);
              return;
            }
            state.ff_done.store(true);
          }) == SX_OK,
      "register method 4");

  const auto init_gear = vehicle::encode(vehicle::GearPosition::Park);
  require(init_gear.ok(), "encode initial gear");
  require(provider.register_field(
              svc, field, someipx::ByteView(init_gear.bytes()),
              [&state](const sx_app_request& req,
                       someipx::ResponseBuilder& resp) {
                const auto g =
                    vehicle::decode<vehicle::GearPosition>(req.data, req.len);
                if (!g.ok() || *g != vehicle::GearPosition::Reverse) {
                  state.bad.store(true);
                  (void)resp.set(SX_ERROR, SX_RETURN_MALFORMED_MESSAGE);
                  return;
                }
                const auto enc = vehicle::encode(*g);
                if (!enc.ok() ||
                    resp.set(SX_RESPONSE, SX_RETURN_OK,
                             someipx::ByteView(enc.bytes())) != SX_OK) {
                  state.bad.store(true);
                }
              }) == SX_OK,
          "register field");

  require(provider.offer_service(svc) == SX_OK, "offer service");
}

void run_consumer_checks(someipx::Application& consumer, sx_service_id svc,
                         sx_field_accessors field,
                         someipx::Application* both_provider) {
  sx_service_match match{};
  match.service_id = svc.service_id;
  match.instance_id = svc.instance_id;
  match.major = svc.major;
  match.instance_is_any = SX_INSTANCE_EXACT;
  match.minor_match = SX_MINOR_EXACT;
  match.minor = svc.minor;

  auto tok_res = consumer.resolve_service(match, 3000U);
  require(tok_res.ok(), "resolve service");
  someipx::ServiceToken token = std::move(tok_res).take();

  std::atomic<bool> bad{false};
  std::atomic<bool> event_temp_done{false};
  std::atomic<bool> event_raw_done{false};
  std::atomic<bool> field_rev_done{false};

  auto sub_ev_res = consumer.subscribe(
      token, 32769U, [&](const sx_event_notification& ev) {
        const auto decoded = vehicle::SensorPayload::decode(ev.data, ev.len);
        if (!decoded.ok()) {
          bad.store(true);
          return;
        }
        if (const float* temp = decoded->as_temperature()) {
          if (*temp == 36.5f) {
            event_temp_done.store(true);
          }
        } else if (const auto* raw = decoded->as_raw_bytes()) {
          const std::vector<uint8_t> expected{0xCAU, 0xFEU, 0xBAU, 0xBEU};
          if (*raw == expected) {
            event_raw_done.store(true);
          }
        }
      });
  require(sub_ev_res.ok(), "subscribe event 32769");
  someipx::SubscriptionGuard sub_ev = std::move(sub_ev_res).take();
  require(sub_ev.wait_active(2000U) == SX_OK, "wait_active event 32769");

  auto sub_fld_res = consumer.subscribe(
      token, field.notifier, [&](const sx_event_notification& ev) {
        const auto g = vehicle::decode<vehicle::GearPosition>(ev.data, ev.len);
        if (!g.ok()) {
          bad.store(true);
          return;
        }
        if (*g == vehicle::GearPosition::Reverse) {
          field_rev_done.store(true);
        }
      });
  require(sub_fld_res.ok(), "subscribe field 32770");
  someipx::SubscriptionGuard sub_fld = std::move(sub_fld_res).take();
  require(sub_fld.wait_active(2000U) == SX_OK, "wait_active field 32770");

  if (both_provider != nullptr) {
    const auto ev1 =
        vehicle::SensorPayload::make_temperature(36.5f).encode();
    require(ev1.ok(), "encode Temperature event");
    SyncFlag pub1;
    require(both_provider->publish_event(
                svc, 32769U, someipx::ByteView(ev1.bytes()),
                [&pub1](sx_result r) { pub1.signal(r); }) == SX_OK,
            "publish Temperature event");
    require(pub1.wait_ms(2000) && pub1.err == SX_OK, "Temperature event ack");
    for (int i = 0; i < 2000 && !event_temp_done.load(); ++i) pause_ms(1);
    require(event_temp_done.load(), "received Temperature event");

    const auto ev2 =
        vehicle::SensorPayload::make_raw_bytes({0xCAU, 0xFEU, 0xBAU, 0xBEU})
            .encode();
    require(ev2.ok(), "encode RawBytes event");
    SyncFlag pub2;
    require(both_provider->publish_event(
                svc, 32769U, someipx::ByteView(ev2.bytes()),
                [&pub2](sx_result r) { pub2.signal(r); }) == SX_OK,
            "publish RawBytes event");
    require(pub2.wait_ms(2000) && pub2.err == SX_OK, "RawBytes event ack");
    for (int i = 0; i < 2000 && !event_raw_done.load(); ++i) pause_ms(1);
    require(event_raw_done.load(), "received RawBytes event");

    // Verify malformed wire rejection over live daemon RR path.
    SyncFlag bad_rr;
    std::atomic<bool> saw_malformed{false};
    const uint8_t corrupt[3] = {0xFFU, 0x00U, 0x01U};
    auto bad_call = consumer.call(
        token, 1U, someipx::ByteView(corrupt, sizeof(corrupt)), 2000U,
        [&](const sx_app_result& res) {
          if (res.kind == SX_RESULT_RESPONSE &&
              res.return_code == SX_RETURN_MALFORMED_MESSAGE) {
            saw_malformed.store(true);
          }
          bad_rr.signal(res.error);
        });
    require(bad_call.ok() && bad_rr.wait_ms(2000) && saw_malformed.load(),
            "live daemon malformed wire RR rejection");
  }

  // 1. Typed RR call with VehicleStatus.
  const auto req_enc = sample_request_status().encode();
  require(req_enc.ok(), "encode VehicleStatus request");
  SyncFlag rr_done;
  auto rr_call = consumer.call(
      token, 1U, someipx::ByteView(req_enc.bytes()), 2000U,
      [&](const sx_app_result& res) {
        if (res.kind != SX_RESULT_RESPONSE || res.return_code != SX_RETURN_OK) {
          bad.store(true);
        } else {
          const auto resp =
              vehicle::VehicleStatus::decode(res.data, res.len);
          if (!resp.ok() || *resp != sample_response_status()) {
            bad.store(true);
          }
        }
        rr_done.signal(res.error);
      });
  require(rr_call.ok() && rr_done.wait_ms(3000) && rr_done.err == SX_OK,
          "RR call completed");

  // 2. Typed Field Setter + Notifier + Getter with GearPosition.
  const auto set_enc = vehicle::encode(vehicle::GearPosition::Reverse);
  require(set_enc.ok(), "encode GearPosition::Reverse");
  SyncFlag setter_done;
  auto set_call = consumer.call(
      token, field.setter, someipx::ByteView(set_enc.bytes()), 2000U,
      [&](const sx_app_result& res) {
        const auto g =
            vehicle::decode<vehicle::GearPosition>(res.data, res.len);
        if (res.kind != SX_RESULT_RESPONSE || res.return_code != SX_RETURN_OK ||
            !g.ok() || *g != vehicle::GearPosition::Reverse) {
          bad.store(true);
        }
        setter_done.signal(res.error);
      });
  require(set_call.ok() && setter_done.wait_ms(3000) &&
              setter_done.err == SX_OK,
          "field setter completed");

  SyncFlag getter_done;
  auto get_call = consumer.call(
      token, field.getter, {}, 2000U, [&](const sx_app_result& res) {
        const auto g =
            vehicle::decode<vehicle::GearPosition>(res.data, res.len);
        if (res.kind != SX_RESULT_RESPONSE || res.return_code != SX_RETURN_OK ||
            !g.ok() || *g != vehicle::GearPosition::Reverse) {
          bad.store(true);
        }
        getter_done.signal(res.error);
      });
  require(get_call.ok() && getter_done.wait_ms(3000) &&
              getter_done.err == SX_OK,
          "field getter completed");

  for (int i = 0;
       i < 3000 && (!field_rev_done.load() || !event_temp_done.load()); ++i) {
    pause_ms(1);
  }
  require(field_rev_done.load(), "field Reverse notification");
  require(event_temp_done.load(), "event Temperature notification");

  // 3. Send FF last so standalone cross-language provider processes see all RR/Field calls first.
  const auto meta_enc = sample_diag_meta().encode();
  require(meta_enc.ok(), "encode DiagnosticMeta");
  SyncFlag ff_sent;
  auto ff_post = consumer.post(
      token, 4U, someipx::ByteView(meta_enc.bytes()), 2000U,
      [&ff_sent](sx_result r) { ff_sent.signal(r); });
  require(ff_post.ok() && ff_sent.wait_ms(3000) && ff_sent.err == SX_OK,
          "FF post completed");

  require(!bad.load(), "consumer typed payload invariants");
  require(sub_fld.unsubscribe() == SX_OK, "unsubscribe field");
  require(sub_ev.unsubscribe() == SX_OK, "unsubscribe event");
  require(token.release() == SX_OK, "release service token");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3 || argc > 4) {
    std::fprintf(stderr,
                 "usage: %s SOCKET CONFIG.toml [both|provider|consumer]\n",
                 argv[0]);
    return 2;
  }
  verify_local_codec_contracts();

  const std::string sock = argv[1];
  const std::string cfg = read_file(argv[2]);
  const std::string mode = (argc == 4) ? argv[3] : "both";
  const sx_service_id svc{4660U, 1U, 1U, 0U};
  const sx_field_accessors field{1U, 1U, 1U, 2U, 3U, 32770U};

  if (mode == "both") {
    auto prov_res =
        someipx::Application::connect(sock, "cpp-typed-provider", cfg);
    require(prov_res.ok(), "connect provider");
    someipx::Application provider = std::move(prov_res).take();

    auto cons_res =
        someipx::Application::connect(sock, "cpp-typed-consumer", cfg);
    require(cons_res.ok(), "connect consumer");
    someipx::Application consumer = std::move(cons_res).take();

    ProviderState state;
    register_provider_handlers(provider, svc, field, state);
    run_consumer_checks(consumer, svc, field, &provider);

    for (int i = 0; i < 3000 && !state.ff_done.load(); ++i) pause_ms(1);
    require(state.ff_done.load() && !state.bad.load(), "provider invariants");

    require(consumer.deinit() == SX_OK, "deinit consumer");
    require(provider.deinit() == SX_OK, "deinit provider");
    std::printf(
        "PASS C++17 typed codec probe (both): RAII (-fno-exceptions -fno-rtti) "
        "RR, FF, Event, Field, malformed rejection\n");
    return 0;
  }

  if (mode == "provider") {
    auto prov_res =
        someipx::Application::connect(sock, "cpp-typed-provider", cfg);
    require(prov_res.ok(), "connect provider");
    someipx::Application provider = std::move(prov_res).take();

    ProviderState state;
    register_provider_handlers(provider, svc, field, state);
    std::printf("READY\n");
    std::fflush(stdout);

    const auto ev =
        vehicle::SensorPayload::make_temperature(36.5f).encode();
    require(ev.ok(), "encode Temperature event");

    for (int i = 0; i < 100 && !state.ff_done.load(); ++i) {
      SyncFlag pub;
      if (provider.publish_event(svc, 32769U, someipx::ByteView(ev.bytes()),
                                 [&pub](sx_result r) { pub.signal(r); }) ==
          SX_OK) {
        (void)pub.wait_ms(1000);
      }
      pause_ms(50);
    }
    for (int i = 0; i < 40; ++i) {
      SyncFlag pub;
      if (provider.publish_event(svc, 32769U, someipx::ByteView(ev.bytes()),
                                 [&pub](sx_result r) { pub.signal(r); }) ==
          SX_OK) {
        (void)pub.wait_ms(1000);
      }
      pause_ms(25);
    }
    require(state.ff_done.load() && !state.bad.load(),
            "provider cross-lang invariants");
    require(provider.deinit() == SX_OK, "deinit provider");
    std::printf("PASS C++17 typed codec probe (provider)\n");
    return 0;
  }

  if (mode == "consumer") {
    auto cons_res =
        someipx::Application::connect(sock, "cpp-typed-consumer", cfg);
    require(cons_res.ok(), "connect consumer");
    someipx::Application consumer = std::move(cons_res).take();

    run_consumer_checks(consumer, svc, field, nullptr);
    require(consumer.deinit() == SX_OK, "deinit consumer");
    std::printf("PASS C++17 typed codec probe (consumer)\n");
    return 0;
  }

  std::fprintf(stderr, "unknown mode: %s\n", mode.c_str());
  return 2;
}
