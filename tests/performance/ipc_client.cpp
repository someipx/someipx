// Public vSomeIP API: one outstanding echo per client, with a registered completion.
#include <vsomeip/vsomeip.hpp>
#include <algorithm>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>
#include <unistd.h>
#include <vector>

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr vsomeip::service_t Service = 0x6a61;
constexpr vsomeip::instance_t Instance = 1;
constexpr vsomeip::method_t Method = 1;
constexpr auto Wait = 3s;

void require(bool condition, const char* failure) {
    if (!condition) {
        std::cerr << failure << std::endl;
        std::abort();
    }
}

class Pacer {
    std::chrono::nanoseconds interval;
    Clock::time_point last{};
public:
    explicit Pacer(unsigned long rate)
        : interval(rate ? 1 + (1000000000 - 1) / rate : 0) {}
    void before_call() {
        if (interval.count() != 0 && last != Clock::time_point{}) {
            std::this_thread::sleep_until(last + interval);
        }
        last = Clock::now();
    }
};

double cpu_seconds(int pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    require(bool(std::getline(stat, line)), "could not read process stat");
    std::istringstream fields(line.substr(line.rfind(')') + 1));
    std::string ignored;
    for (int i = 0; i < 11; ++i) fields >> ignored;
    unsigned long user = 0, system = 0;
    require(bool(fields >> user >> system), "missing process CPU times");
    const long hz = sysconf(_SC_CLK_TCK);
    require(hz > 0, "invalid clock ticks per second");
    return static_cast<double>(user + system) / hz;
}

void distribution(std::vector<double>& data) {
    std::sort(data.begin(), data.end());
    const auto n = data.size();
    std::cout << "{\"samples\":" << n << ",\"p50_us\":" << data[n / 2]
              << ",\"p95_us\":" << data[n * 95 / 100] << ",\"p99_us\":" << data[n * 99 / 100]
              << ",\"max_us\":" << data.back() << '}';
}

int main(int argc, char** argv) {
    if (argc != 6) {
        std::cerr << "usage: vsomeip-performance-ipc-client PAYLOAD_BYTES CLIENTS SAMPLES_PER_CLIENT ROUTER_PID PROVIDER_PID\n";
        return 2;
    }
    const auto size = std::stoul(argv[1]);
    const auto count = std::stoul(argv[2]);
    const auto samples = std::stoul(argv[3]);
    const auto router = std::stoi(argv[4]);
    const auto provider = std::stoi(argv[5]);
    const auto* limit = std::getenv("SX_IPC_MAX_RPS");
    const auto rate = limit ? std::stoul(limit) : 0;
    require(!limit || (rate > 0 && count == 1), "pacing requires one IPC client and a positive rate");
    require(count > 0 && samples > 0, "clients and samples must be positive");
    std::vector<vsomeip::byte_t> bytes(size);
    for (size_t i = 0; i < size; ++i) bytes[i] = i % 251;
    auto runtime = vsomeip::runtime::get();
    std::vector<std::thread> clients;
    std::vector<std::vector<double>> values(count);
    std::barrier gate(static_cast<std::ptrdiff_t>(count + 1));
    for (size_t i = 0; i < count; ++i) {
        clients.emplace_back([&, i] {
            auto app = runtime->create_application("ipc-client-" + std::to_string(i));
            require(app->init(), "could not initialize vSomeIP application");
            std::condition_variable cv;
            std::mutex mutex;
            bool available = false;
            std::shared_ptr<vsomeip::message> reply;
            app->register_availability_handler(Service, Instance, [&](auto, auto, bool up) {
                std::lock_guard lock(mutex);
                available = up;
                cv.notify_one();
            }, 1, 0);
            app->register_message_handler(Service, Instance, Method, [&](auto message) {
                std::lock_guard lock(mutex);
                require(!reply, "duplicate outstanding reply");
                reply = message;
                cv.notify_one();
            });
            app->request_service(Service, Instance, 1, 0);
            std::thread worker([&] { app->start(); });
            {
                std::unique_lock lock(mutex);
                require(cv.wait_for(lock, 15s, [&] { return available; }), "service unavailable");
            }
            auto payload = runtime->create_payload(bytes);
            auto call = [&] {
                auto request = runtime->create_request();
                request->set_service(Service);
                request->set_instance(Instance);
                request->set_method(Method);
                request->set_interface_version(1);
                request->set_payload(payload);
                app->send(request);
                std::shared_ptr<vsomeip::message> response;
                {
                    std::unique_lock lock(mutex);
                    require(cv.wait_for(lock, Wait, [&] { return bool(reply); }), "reply timeout");
                    response.swap(reply);
                }
                auto body = response->get_payload();
                require(response->get_session() == request->get_session()
                    && response->get_message_type() == vsomeip::message_type_e::MT_RESPONSE
                    && response->get_return_code() == vsomeip::return_code_e::E_OK
                    && body->get_length() == size
                    && (size == 0 || std::equal(bytes.begin(), bytes.end(), body->get_data())),
                    "echo reply does not match");
            };
            values[i].reserve(samples);
            Pacer pacer(rate);
            for (unsigned n = 0; n < 50; ++n) {
                pacer.before_call();
                call();
            }
            gate.arrive_and_wait();
            gate.arrive_and_wait();
            for (size_t n = 0; n < samples; ++n) {
                pacer.before_call();
                auto start = Clock::now();
                call();
                values[i].push_back(std::chrono::duration<double, std::micro>(Clock::now() - start).count());
            }
            gate.arrive_and_wait();
            gate.arrive_and_wait();
            app->stop();
            worker.join();
        });
    }
    gate.arrive_and_wait();
    const auto cpu = [&] {
        return std::pair(cpu_seconds(router), cpu_seconds(provider) + cpu_seconds(getpid()));
    };
    const auto cpu_start = cpu();
    const auto start = Clock::now();
    gate.arrive_and_wait();
    gate.arrive_and_wait();
    const auto elapsed = std::chrono::duration<double>(Clock::now() - start).count();
    const auto cpu_end = cpu();
    gate.arrive_and_wait();
    for (auto& client : clients) client.join();
    std::cout << std::setprecision(12)
              << "RESULT {\"mode\":\"ipc\",\"ipc_completion\":\"registered\",\"errors\":0"
              << ",\"ipc_max_rps\":" << (rate ? std::to_string(rate) : "null")
              << ",\"payload_bytes\":" << size << ",\"clients\":" << count
              << ",\"samples_per_client\":" << samples << ",\"warmup_per_client\":50"
              << ",\"elapsed_seconds\":" << elapsed
              << ",\"daemon_cpu_us_per_op\":" << (cpu_end.first - cpu_start.first) * 1e6 / (count * samples)
              << ",\"app_cpu_us_per_op\":" << (cpu_end.second - cpu_start.second) * 1e6 / (count * samples)
              << ",\"operations_per_second\":" << count * samples / elapsed << ",\"latencies\":[";
    std::vector<double> pooled;
    pooled.reserve(count * samples);
    for (auto& latency : values) {
        if (&latency != &values.front()) std::cout << ',';
        pooled.insert(pooled.end(), latency.begin(), latency.end());
        distribution(latency);
    }
    std::cout << "],\"pooled_latency\":";
    distribution(pooled);
    std::cout << "}\n";
}
