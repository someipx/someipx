// Independent vSomeIP peer for the public-SDK network acceptance application.
#include <vsomeip/vsomeip.hpp>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>
#include <sstream>

using namespace std::chrono_literals;
namespace fs = std::filesystem;
constexpr vsomeip::service_t service = 0x6a61;
constexpr vsomeip::instance_t instance = 1;
using Bytes = std::vector<vsomeip::byte_t>;
Bytes pattern(size_t size) {
    Bytes bytes(size);
    for (size_t i = 0; i < size; ++i) bytes[i] = i % 251;
    return bytes;
}
void require(bool value, const std::string& message) {
    if (!value) throw std::runtime_error(message);
}
void write(const fs::path& path, const std::string& text) {
    std::ofstream stream(path);
    stream << text;
    require(bool(stream), "cannot write " + path.string());
}
fs::path extension(fs::path path, const char* ext) { return path.replace_extension(ext); }

struct TransientCallError : std::runtime_error { using std::runtime_error::runtime_error; };
struct WaitTimeout : std::runtime_error { using std::runtime_error::runtime_error; };
Bytes stamped(size_t size, uint64_t generation, uint64_t sequence) {
    auto bytes = pattern(size);
    for (unsigned i = 0; i < 8; ++i) { bytes[i] = generation >> (56 - i*8); bytes[i+8] = sequence >> (56 - i*8); }
    return bytes;
}
uint64_t number(const Bytes& bytes, unsigned offset) {
    uint64_t value = 0;
    for (unsigned i = offset; i < offset + 8; ++i) value = (value << 8) | bytes[i];
    return value;
}
class Peer {
    std::shared_ptr<vsomeip::application> app = vsomeip::runtime::get()->create_application("interop");
    std::mutex mutex;
    std::condition_variable changed;
    bool registered = false, available = false;
    std::string failure;
    std::shared_ptr<vsomeip::message> response;
    std::map<unsigned, bool> acknowledgements;
    std::map<unsigned, bool> events;
    bool initial_field = false, updated_field = false;
    Bytes field{7};
    unsigned rr = 0, ff = 0;
    bool provider, sustained;
    vsomeip::session_t expected_session = 0;
    std::map<unsigned, uint64_t> event_counts, event_generations, event_sequences;
    uint64_t discoveries = 0, duplicates = 0, reordered = 0, gaps = 0;

    template<class Predicate> void wait(Predicate predicate, const char* step, std::chrono::milliseconds timeout = 15s) {
        std::unique_lock lock(mutex);
        if (!changed.wait_for(lock, timeout, [&] { return !failure.empty() || predicate(); }))
            throw WaitTimeout(std::string("timeout: ") + step);
        require(failure.empty(), failure);
    }
    std::shared_ptr<vsomeip::payload> payload(const Bytes& bytes) {
        auto value = vsomeip::runtime::get()->create_payload();
        value->set_data(bytes);
        return value;
    }
    void notify(unsigned event, const Bytes& bytes) {
        app->notify(service, instance, event, payload(bytes), true);
    }
    void on_message(const std::shared_ptr<vsomeip::message>& message) {
        std::lock_guard lock(mutex);
        auto p = message->get_payload();
        Bytes bytes(p->get_data(), p->get_data() + p->get_length());
        const auto method = message->get_method();
        if (provider) {
            if (method == 3) {
                const bool valid_payload = sustained
                    ? bytes.size() == 64 && number(bytes, 0) == 3
                        && bytes == stamped(64, 3, number(bytes, 8))
                    : bytes == Bytes{'f','f','-','a','c','c','e','p','t','e','d','-','o','n','-','p','e','e','r'};
                if (message->get_message_type() != vsomeip::message_type_e::MT_REQUEST_NO_RETURN
                    || !valid_payload)
                    failure = "invalid fire-and-forget request";
                ++ff;
            } else {
                auto reply = vsomeip::runtime::get()->create_response(message);
                if (method == 1 || method == 2) ++rr;
                else if (method == 4) bytes = field;
                else if (method == 5) { field = bytes; notify(0x8002, field); }
                else { failure = "unexpected method"; }
                reply->set_payload(payload(bytes));
                app->send(reply);
            }
        } else if (message->get_message_type() == vsomeip::message_type_e::MT_NOTIFICATION) {
            if (method == 0x8002) {
                if (bytes == Bytes{7}) initial_field = true;
                else if (bytes == Bytes{42}) updated_field = true;
                else failure = "invalid Field notification";
            } else {
                const auto size = method == 0x8003 ? 4096u : 65536u;
                if (sustained && bytes.size() == size) {
                    const auto generation = number(bytes,0), sequence = number(bytes,8);
                    if (bytes != stamped(size,generation,sequence)) failure = "event payload mismatch";
                    if (event_generations[method] == generation && event_counts[method]) {
                        auto old = event_sequences[method];
                        if (sequence == old) ++duplicates;
                        else if (sequence < old) ++reordered;
                        else gaps += sequence - old - 1;
                    }
                    event_generations[method] = generation;
                    event_sequences[method] = sequence;
                } else if (bytes != pattern(size)) failure = "event payload mismatch";
                events[method] = true;
            }
            ++event_counts[method];
        } else if (message->get_session() == expected_session) response = message;
        changed.notify_all();
    }
    Bytes call(unsigned method, const Bytes& bytes, bool reliable = false, bool no_return = false, std::chrono::milliseconds timeout = 15s) {
        auto request = vsomeip::runtime::get()->create_request(reliable);
        request->set_service(service); request->set_instance(instance);
        request->set_interface_version(1); request->set_method(method);
        request->set_payload(payload(bytes));
        if (no_return) request->set_message_type(vsomeip::message_type_e::MT_REQUEST_NO_RETURN);
        { std::lock_guard lock(mutex); response.reset(); app->send(request); expected_session = request->get_session(); }
        if (no_return) return {};
        auto step = "method " + std::to_string(method) + " response";
        wait([&] { return bool(response); }, step.c_str(), timeout);
        std::lock_guard lock(mutex);
        require(response->get_method() == method && response->get_session() == request->get_session(), "mismatched response identity");
        if (sustained && (response->get_message_type() == vsomeip::message_type_e::MT_ERROR
                         || response->get_return_code() != vsomeip::return_code_e::E_OK)) {
            throw TransientCallError("remote method " + std::to_string(method) + " code=" + std::to_string(static_cast<unsigned>(response->get_return_code())));
        }
        require(response->get_message_type() == vsomeip::message_type_e::MT_RESPONSE
                && response->get_return_code() == vsomeip::return_code_e::E_OK, "invalid response header");
        auto p = response->get_payload();
        return Bytes(p->get_data(), p->get_data() + p->get_length());
    }
public:
    explicit Peer(bool is_provider, bool is_sustained = false) : provider(is_provider), sustained(is_sustained) {
        require(app->init(), "vSomeIP initialization failed");
        app->register_message_handler(service, instance, vsomeip::ANY_METHOD,
                [this](auto message) { on_message(message); });
        app->register_state_handler([this](auto state) {
            if (state != vsomeip::state_type_e::ST_REGISTERED) return;
            if (provider) app->offer_service(service, instance, 1, 0);
            else app->request_service(service, instance, 1, 0);
            { std::lock_guard lock(mutex); registered = true; }
            changed.notify_all();
        });
        app->register_availability_handler(service, instance, [this](auto, auto, bool value) {
            { std::lock_guard lock(mutex); available = value; if (value) ++discoveries; }
            changed.notify_all();
        }, 1, 0);
        for (unsigned event : {0x8001, 0x8002, 0x8003, 0x8004}) {
            const unsigned group = event == 0x8003 ? 2 : event == 0x8004 ? 3 : 1;
            auto type = event == 0x8002 ? vsomeip::event_type_e::ET_FIELD : vsomeip::event_type_e::ET_EVENT;
            auto reliability = event == 0x8003 ? vsomeip::reliability_type_e::RT_RELIABLE
                                             : vsomeip::reliability_type_e::RT_UNRELIABLE;
            if (provider) app->offer_event(service, instance, event, {static_cast<vsomeip::eventgroup_t>(group)},
                                          type, 0ms, false, true, nullptr, reliability);
            else {
                app->request_event(service, instance, event, {static_cast<vsomeip::eventgroup_t>(group)}, type, reliability);
                app->register_subscription_status_handler(service, instance, group, event,
                    [this](auto, auto, auto group_id, auto, uint16_t error) {
                        std::lock_guard lock(mutex);
                        if (error) failure = "subscription NACK " + std::to_string(error);
                        else acknowledgements[group_id] = true;
                        changed.notify_all();
                    });
            }
        }
        if (provider) notify(0x8002, field);
    }
    void run_sustained(const fs::path& result, const fs::path& stop_file, uint64_t generation);
    void start() { app->start(); }
    void stop() { app->stop(); }
    void run(const fs::path& result, const fs::path& stop_file) {
        wait([&] { return registered; }, "application registration");
        if (provider) {
            std::cout << "PROVIDER_READY" << std::endl;
            const auto deadline = std::chrono::steady_clock::now() + 120s;
            while (!fs::exists(stop_file)) {
                require(std::chrono::steady_clock::now() < deadline, "provider stop deadline");
                auto suspended = extension(stop_file, ".suspend");
                if (fs::exists(suspended)) {
                    write(extension(stop_file, ".quiesced"), "ready");
                    while (fs::exists(suspended) && !fs::exists(stop_file)) std::this_thread::sleep_for(25ms);
                    fs::remove(extension(stop_file, ".quiesced"));
                    continue;
                }
                notify(0x8001, pattern(65536));
                notify(0x8003, pattern(4096));
                notify(0x8004, pattern(65536));
                std::this_thread::sleep_for(200ms);
            }
            app->stop_offer_service(service, instance, 1, 0);
            std::this_thread::sleep_for(300ms);
            std::lock_guard lock(mutex);
            require(failure.empty(), failure);
            write(result, "{\"role\":\"provider\",\"rr_received\":" + std::to_string(rr)
                    + ",\"ff_received\":" + std::to_string(ff) + "}\n");
        } else {
            wait([&] { return available; }, "SD discovery");
            for (auto group : {1,2,3}) app->subscribe(service, instance, group, 1);
            wait([&] { return acknowledgements[1] && acknowledgements[2] && acknowledgements[3] && initial_field; },
                 "subscriptions and initial Field");
            std::cout << "SUBSCRIPTIONS_ACTIVE initial_field=7" << std::endl;
            for (auto method : {1,2}) for (size_t size : {0,64,1400,1401,65536}) {
                std::cout << "CALL method=" << method << " bytes=" << size << std::endl;
                require(call(method, pattern(size), method == 2) == pattern(size), "echo payload mismatch");
            }
            const std::string ff_text = "ff-accepted-on-peer";
            call(3, Bytes(ff_text.begin(), ff_text.end()), false, true);
            require(call(5, {42}) == Bytes{42}, "Field Setter response");
            require(call(4, {}) == Bytes{42}, "Field Getter response");
            wait([&] { return updated_field && events[0x8001] && events[0x8003] && events[0x8004]; }, "event payloads");
            for (auto group : {1,2,3}) app->unsubscribe(service, instance, group);
            write(extension(result, ".ready"), "ready for lease expiry");
            wait([&] { return !available; }, "SD TTL expiry");
            write(extension(result, ".expired"), "expired");
            wait([&] { return available; }, "SD recovery");
            const std::string recovery = "after-lease-recovery";
            require(call(1, Bytes(recovery.begin(), recovery.end())) == Bytes(recovery.begin(), recovery.end()), "recovery response");
            app->release_service(service, instance);
            write(result, "{\"role\":\"consumer\",\"scenario\":\"full\",\"rr_cases\":10,\"ff\":true,\"field\":true,"
                          "\"udp_tp_event\":true,\"tcp_event\":true,\"multicast_tp_event\":true,\"lease_expiry_and_recovery\":true}\n");
        }
        std::cout << "ACCEPTANCE_PASS" << std::endl;
    }
};
#include "vsomeip_lifecycle.hpp"
int main(int argc, char** argv) {
    if ((argc != 4 && argc != 6) || (std::string(argv[1]) != "provider" && std::string(argv[1]) != "consumer")) {
        std::cerr << "usage: vsomeip_peer provider|consumer RESULT STOP_FILE [sustained GENERATION]\n"; return 2;
    }
    try {
        const bool sustained = argc == 6 && std::string(argv[4]) == "sustained";
        Peer peer(std::string(argv[1]) == "provider", sustained);
        std::thread dispatcher([&] { peer.start(); });
        int status = 0;
        try { if (sustained) peer.run_sustained(argv[2], argv[3], std::stoull(argv[5]));
              else peer.run(argv[2], argv[3]); }
        catch (const std::exception& error) { std::cerr << error.what() << std::endl; status = 1; }
        peer.stop(); dispatcher.join();
        return status;
    } catch (const std::exception& error) { std::cerr << error.what() << std::endl; return 1; }
}
