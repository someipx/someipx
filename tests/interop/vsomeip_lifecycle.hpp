// Sustained mode shares the same vSomeIP application, callbacks and service definition.
void status(const fs::path& result, const std::string& text) {
    auto temporary = extension(result, ".writing");
    write(temporary, text);
    fs::rename(temporary, extension(result, ".status"));
}
std::string json_map(const std::map<unsigned,uint64_t>& values) {
    std::ostringstream stream;
    stream << '{';
    bool first = true;
    for (auto [key,value] : values) {
        if (!first) stream << ',';
        first = false;
        stream << '"' << key << "\":" << value;
    }
    stream << '}';
    return stream.str();
}
void Peer::run_sustained(const fs::path& result, const fs::path& stop_file, uint64_t generation) {
    wait([&] { return registered; }, "application registration");
    if (provider) {
        uint64_t sequence = 0;
        while (!fs::exists(stop_file)) {
            ++sequence;
            notify(0x8001, stamped(65536,generation,sequence));
            notify(0x8003, stamped(4096,generation,sequence));
            notify(0x8004, stamped(65536,generation,sequence));
            {
                std::lock_guard lock(mutex);
                require(failure.empty(), failure);
                status(result, "{\"generation\":" + std::to_string(generation) + ",\"sequence\":" + std::to_string(sequence)
                        + ",\"rr_received\":" + std::to_string(rr) + "}");
            }
            std::this_thread::sleep_for(200ms);
        }
        app->stop_offer_service(service,instance,1,0);
        std::this_thread::sleep_for(300ms);
        write(result,"{\"rr_received\":" + std::to_string(rr) + "}");
        return;
    }
    wait([&] { return available; }, "SD discovery");
    for (auto group : {1,2,3}) app->subscribe(service,instance,group,1);
    wait([&] { return acknowledgements[1] && acknowledgements[2] && acknowledgements[3] && event_counts[0x8002] > 0; }, "initial subscriptions");
    uint64_t cycles = 0, errors = 0, checkpoint = 0, command_id = 0, target_generation = 0, command_cycles = 0;
    uint64_t max_cycle_ms = 0;
    std::map<unsigned,uint64_t> baseline;
    while (!fs::exists(stop_file)) {
        {
            std::ifstream command(extension(result,".command"));
            uint64_t id, target;
            if (command >> id >> target && id != command_id) {
                command_id = id; target_generation = target; command_cycles = cycles;
                std::lock_guard lock(mutex);
                baseline = event_counts;
            }
        }
        bool ready;
        { std::lock_guard lock(mutex); require(failure.empty(),failure); ready = available; }
        if (ready) {
            auto started = std::chrono::steady_clock::now();
            try {
                for (auto method : {1,2}) {
                    auto bytes = stamped(65536,method,cycles+errors+1);
                    require(call(method,bytes,method==2,false,2s) == bytes, "RR payload mismatch");
                }
                const Bytes value{static_cast<uint8_t>((cycles+errors) % 2 ? 7 : 42)};
                require(call(5,value,false,false,2s) == value,"Setter mismatch");
                require(call(4,{},false,false,2s) == value,"Getter mismatch");
                ++cycles;
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-started).count();
                max_cycle_ms = std::max(max_cycle_ms,static_cast<uint64_t>(elapsed));
            } catch (const WaitTimeout& error) { ++errors; std::cerr << "CALL_FAILED " << error.what() << std::endl; }
              catch (const TransientCallError& error) { ++errors; std::cerr << "CALL_FAILED " << error.what() << std::endl; }
        }
        {
            std::lock_guard lock(mutex);
            bool fresh = cycles > command_cycles;
            for (auto event : {0x8001,0x8002,0x8003,0x8004}) {
                fresh = fresh && event_counts[event] > baseline[event]
                        && (event == 0x8002 || event_generations[event] == target_generation);
            }
            if (fresh && command_id > checkpoint) checkpoint = command_id;
            status(result,"{\"generation\":" + std::to_string(generation) + ",\"checkpoint\":" + std::to_string(checkpoint)
                    + ",\"cycles\":" + std::to_string(cycles) + ",\"errors\":" + std::to_string(errors)
                    + ",\"discoveries\":" + std::to_string(discoveries) + ",\"events\":" + json_map(event_counts)
                    + ",\"event_generations\":" + json_map(event_generations) + ",\"event_sequences\":" + json_map(event_sequences)
                    + ",\"duplicates\":" + std::to_string(duplicates) + ",\"reordered\":" + std::to_string(reordered)
                    + ",\"gaps\":" + std::to_string(gaps) + ",\"max_cycle_ms\":" + std::to_string(max_cycle_ms) + "}");
        }
        std::this_thread::sleep_for(200ms);
    }
    for (auto group : {1,2,3}) app->unsubscribe(service,instance,group);
    app->release_service(service,instance);
    write(result,"{\"cycles\":" + std::to_string(cycles) + ",\"errors\":" + std::to_string(errors) + "}");
}
