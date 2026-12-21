// Identical echo/event provider role using the independent vSomeIP API.
#include <vsomeip/vsomeip.hpp>
#include <chrono>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <iostream>
using namespace std::chrono_literals;
int main(int argc,char** argv) {
    if(argc!=2)return 2;
    auto app=vsomeip::runtime::get()->create_application("performance");
    if(!app->init())return 3;
    for(auto method:{1,2,3})app->register_message_handler(0x6a61,1,method,[app](auto request){
        if(request->get_method()==3) {
            auto input=request->get_payload();if(input->get_length()!=16)return;
            auto data=input->get_data();uint64_t size=0;for(unsigned i=8;i<16;++i)size=(size<<8)|data[i];
            if(size<8||size>1048576)return;
            std::vector<vsomeip::byte_t> body(size);for(size_t i=0;i<size;++i)body[i]=i%251;
            std::copy(data,data+8,body.begin());auto event=vsomeip::runtime::get()->create_payload();event->set_data(body);
            app->notify(0x6a61,1,0x8001,event,true);
        }
        auto response=vsomeip::runtime::get()->create_response(request);
        response->set_payload(request->get_payload());app->send(response);
    });
    app->offer_event(0x6a61,1,0x8001,{1},vsomeip::event_type_e::ET_EVENT,0ms,false,true,nullptr,vsomeip::reliability_type_e::RT_UNRELIABLE);
    app->register_state_handler([app](auto state){if(state==vsomeip::state_type_e::ST_REGISTERED)app->offer_service(0x6a61,1,1,0);});
    std::thread worker([app]{app->start();});
    std::filesystem::path control(argv[1]);auto ready=control;ready.replace_extension("ready");std::ofstream(ready)<<"ready";
    std::string previous;
    while(true){
        std::ifstream in(control);std::string command((std::istreambuf_iterator<char>(in)),{});
        if(!command.empty()&&command!=previous){
            previous=command;std::istringstream words(command);std::string action,id;size_t size,count;uint64_t interval;
            words>>action;if(action=="stop")break;
            if(action=="notify"){
                words>>id>>size>>count>>interval;if(size<8||!words){app->stop();worker.join();return 4;}
                auto started=std::chrono::steady_clock::now();
                for(size_t sequence=0;sequence<count;++sequence){
                    std::vector<vsomeip::byte_t> body(size);for(size_t i=0;i<size;++i)body[i]=i%251;
                    for(unsigned i=0;i<8;++i)body[i]=uint64_t(sequence)>>(56-i*8);
                    auto payload=vsomeip::runtime::get()->create_payload();payload->set_data(body);
                    app->notify(0x6a61,1,0x8001,payload,true);
                    std::this_thread::sleep_until(started+std::chrono::microseconds(interval*(sequence+1)));
                }
                auto done=control;done.replace_extension("done");std::ofstream(done)<<command;
            }
        }
        std::this_thread::sleep_for(10ms);
    }
    app->stop();worker.join();return 0;
}
