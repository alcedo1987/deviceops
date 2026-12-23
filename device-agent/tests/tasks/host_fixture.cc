#include "tasks/journal.h"
#include <fstream>
#include <iostream>
#include <iterator>
#include <openssl/ssl.h>
#include <grpc/grpc.h>

using namespace device_agent::tasks;
namespace fs=std::filesystem;
namespace {
std::string read(const fs::path& p){
    std::ifstream f(p,std::ios::binary);
    if(!f)throw std::runtime_error("fixture TLS material missing");
    return {std::istreambuf_iterator<char>(f),{}};
}
struct Runtime{
    Runtime(){
        if(OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT,nullptr)!=1)throw std::runtime_error("fixture TLS init");
        grpc_init();
    }
    ~Runtime(){grpc_shutdown_blocking();}
};
}
int main(int argc,char** argv){
    if(argc!=8)return 2;
    try{
        Runtime runtime;
        const fs::path tls=argv[2],root=argv[4];
        grpc::SslCredentialsOptions opts;
        opts.pem_root_certs=read(tls/"ca.pem");
        opts.pem_cert_chain=read(tls/(std::string(argv[3])+".pem"));
        opts.pem_private_key=read(tls/(std::string(argv[3])+".key"));
        grpc::ChannelArguments args;
        args.SetInt(GRPC_ARG_ENABLE_RETRIES,0);args.SetInt(GRPC_ARG_USE_LOCAL_SUBCHANNEL_POOL,1);
        Transport transport(grpc::CreateCustomChannel(argv[1],grpc::SslCredentials(opts),args));
        const std::string mode=argv[5],id=argv[6],fault=argv[7];
        Journal journal(root);
        Outcome result=Outcome::Hold;
        if(mode=="recover")result=journal.recover(transport,id,fault=="stop");
        else if(mode=="recover-all"){
            auto rows=journal.recoverPending(transport);
            if(rows.size()!=1||rows.front().first!=id)return 3;
            result=rows.front().second;
        }
        else{
            std::vector<wire::OperationOffer> offers;
            const auto status=transport.poll(offers);
            if(!status.ok()){std::cout<<"RPC "<<status.error_code()<<'\n';return 0;}
            if(mode=="poll"){std::cout<<"POLL "<<offers.size()<<'\n';return 0;}
            for(const auto& offer:offers)if(offer.operation_id()==id){
                result=journal.run(transport,offer,fault=="stop",[&](Stage stage){
                    if((fault=="claim"&&stage==Stage::ClaimRecorded)||
                       (fault=="before-effect"&&stage==Stage::BeforeEffect)||
                       (fault=="after-effect"&&stage==Stage::AfterEffect)||
                       (fault=="after-report"&&stage==Stage::ReportPersisted))
                        std::_Exit(42);
                });
                break;
            }
        }
        std::cout<<(result==Outcome::Done?"DONE":result==Outcome::Retry?"RETRY":"HOLD")<<'\n';
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
