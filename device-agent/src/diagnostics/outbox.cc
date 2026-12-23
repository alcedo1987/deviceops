#include "diagnostics/diagnostics.h"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <regex>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace device_agent::diagnostics {
namespace fs=std::filesystem;
namespace {
std::string read(const fs::path& p) {
    std::ifstream in(p,std::ios::binary);
    if(!in) throw std::runtime_error("cannot read diagnostic outbox entry");
    std::string b(max_frame+1,'\0'); in.read(b.data(),static_cast<std::streamsize>(b.size()));
    b.resize(static_cast<size_t>(in.gcount()));
    if (in.bad()||b.size()>max_frame)throw std::runtime_error("invalid diagnostic outbox entry");
    return b;
}
void sync_dir(const fs::path& p) {
#ifdef _WIN32
    // Atomic write-through rename below provides the publication barrier on Windows.
    (void)p;
#else
    int fd=open(p.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0)throw std::runtime_error("open outbox directory");
    const int result=fsync(fd);
    close(fd);
    if(result!=0)throw std::runtime_error("sync outbox directory");
#endif
}
void publish(const fs::path& dest,std::string_view bytes) {
    fs::path temp=dest;temp+=".part";
#ifdef _WIN32
    HANDLE h=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("create outbox entry");
    DWORD n=0;
    const bool success=WriteFile(h,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr)&&n==bytes.size()&&FlushFileBuffers(h);
    CloseHandle(h);
    if(!success||!MoveFileExW(temp.c_str(),dest.c_str(),MOVEFILE_WRITE_THROUGH)) {
        fs::remove(temp);throw std::runtime_error("publish outbox entry");
    }
#else
    int fd=open(temp.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
    if(fd<0)throw std::runtime_error("create outbox entry");
    bool ok=true;
    while(!bytes.empty()) {
        const auto n=write(fd,bytes.data(),bytes.size());
        if(n<0&&errno==EINTR)continue;
        if(n<=0){ok=false;break;}
        bytes.remove_prefix(static_cast<size_t>(n));
    }
    ok=ok&&fsync(fd)==0;
    if(close(fd)!=0)ok=false;
    // link is a no-replace publication; an already committed entry cannot be overwritten.
    if(!ok||link(temp.c_str(),dest.c_str())!=0) {
        fs::remove(temp);throw std::runtime_error("publish outbox entry");
    }
    fs::remove(temp);sync_dir(dest.parent_path());
#endif
}
bool alive(const wire::DiagnosticReport& r,const std::string& boot,uint64_t now) {
    return r.has_sample_mono_ms()&&r.boot_id()==boot&&r.sample_mono_ms()<=now&&now-r.sample_mono_ms()<ttl_ms;
}
wire::DiagnosticReport decode(const std::string& b) {
    wire::DiagnosticReport r;
    if(b.empty()||b.size()>max_frame||!r.ParseFromString(b)||r.schema_major()!=1||!r.seq()||r.operation_id().empty()||
       r.provider().empty()||r.boot_id().empty()||r.agent_session().empty()||!r.has_sample_mono_ms())
        throw std::invalid_argument("invalid outbox frame");
    return r;
}
}
Outbox::Outbox(fs::path p):dir_(std::move(p)) {
    if(fs::is_symlink(fs::symlink_status(dir_)))throw std::invalid_argument("outbox must not be a link");
    fs::create_directories(dir_);
#ifndef _WIN32
    fs::permissions(dir_,fs::perms::owner_all);
#endif
    // Caller provides an exclusively owned private directory. Discard unpublished crash remnants.
    for(const auto& e:fs::directory_iterator(dir_))
        if(e.path().extension()==".part"){
            if(e.symlink_status().type()!=fs::file_type::regular)throw std::invalid_argument("invalid outbox temporary member");
            fs::remove(e.path());
        }
}
std::vector<fs::path> Outbox::entries()const {
    std::vector<fs::path> out;
    static const std::regex name("[0-9]{20}\\.pb");
    for(const auto& e:fs::directory_iterator(dir_))
        if(std::regex_match(e.path().filename().string(),name)) {
            if(e.symlink_status().type()!=fs::file_type::regular)throw std::invalid_argument("invalid outbox member");
            out.push_back(e.path());
        }
    std::sort(out.begin(),out.end());return out;
}
void Outbox::gap(){if(!needs_resnapshot())publish(dir_/"gap","1");}
bool Outbox::needs_resnapshot()const{return fs::exists(dir_/"gap");}
void Outbox::clear_gap(){if(fs::remove(dir_/"gap"))sync_dir(dir_);}
size_t Outbox::size()const{return entries().size();}
size_t Outbox::expire(const std::string& boot,uint64_t now) {
    size_t n=0;
    for(const auto& e:entries()){
        bool stale=false;
        try{stale=!alive(decode(read(e)),boot,now);}catch(const std::invalid_argument&){stale=true;}
        if(stale){gap();fs::remove(e);++n;}
    }
    if(n)sync_dir(dir_);
    return n;
}
Outbox::Put Outbox::enqueue(const std::string& b,const std::string& boot,uint64_t now) {
    wire::DiagnosticReport r;
    try{r=decode(b);}catch(const std::invalid_argument&){return Put::Invalid;}
    expire(boot,now);
    if(!alive(r,boot,now)){gap();return Put::Stale;}
    const auto list=entries();
    uint64_t total=0;
    for(const auto& e:list) {
        const auto prev=read(e);const auto p=decode(prev);
        if(p.provider()!=r.provider())return Put::Invalid;
        if(p.boot_id()==r.boot_id()&&p.agent_session()==r.agent_session()&&p.seq()==r.seq())
            return prev==b?Put::Existing:Put::Invalid;
        total+=prev.size();
    }
    if(list.size()>=64||total+b.size()>2u*1024*1024){gap();return Put::Full;}
    const auto ordinal=list.empty()?1:std::stoull(list.back().stem().string())+1;
    if(ordinal==0)throw std::overflow_error("outbox entry ordinal");
    std::ostringstream name;name<<std::setfill('0')<<std::setw(20)<<ordinal<<".pb";
    publish(dir_/name.str(),b);return Put::Added;
}
std::vector<Transport::Result> Outbox::flush(Transport& t,const std::string& boot,uint64_t now) {
    expire(boot,now);
    std::vector<Transport::Result> result;
    for(const auto& e:entries()) {
        auto b=read(e);const auto frame=decode(b);
        result.push_back(t.send(b));
        const auto& r=result.back();
        if(r.status!=grpc::StatusCode::OK||r.ack.seq()!=frame.seq()||r.ack.operation_id()!=frame.operation_id()||
           !r.ack.has_first_received_unix_ms()||
           (r.ack.code()!=wire::ACK_CODE_COMMITTED&&r.ack.code()!=wire::ACK_CODE_DUPLICATE))break;
        fs::remove(e);sync_dir(dir_);
    }
    return result;
}
}
