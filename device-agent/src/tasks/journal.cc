#include "tasks/journal.h"
#include <algorithm>
#include <fstream>
#ifdef __ANDROID__
// The pinned Android gRPC distribution ships libcrypto without public headers.
extern "C" unsigned char* SHA256(const unsigned char*, std::size_t, unsigned char*);
#else
#include <openssl/sha.h>
#endif
#include <regex>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <linux/fs.h>
#include <sys/syscall.h>
#endif
#endif

namespace device_agent::tasks {
namespace fs=std::filesystem;
namespace {
struct CorruptJournal final : std::runtime_error {
    using std::runtime_error::runtime_error;
};

bool identity(const std::string& s) {
    static const std::regex valid("[a-f0-9]{64}");
    return std::regex_match(s,valid);
}
bool regular(const fs::path& p) {
    const auto t=fs::symlink_status(p).type();
    if(t==fs::file_type::not_found)return false;
    if(t!=fs::file_type::regular)throw CorruptJournal("task journal member is not a regular file");
    return true;
}
void directory(const fs::path& p) {
    fs::create_directories(p);
    if(fs::symlink_status(p).type()!=fs::file_type::directory)throw std::runtime_error("invalid task journal directory");
#ifdef _WIN32
    if(GetFileAttributesW(p.c_str())&FILE_ATTRIBUTE_REPARSE_POINT)throw std::runtime_error("reparse journal");
#else
    fs::permissions(p,fs::perms::owner_all);
#endif
}
void flushDir(const fs::path& p) {
#ifdef _WIN32
    (void)p; // publication uses MOVEFILE_WRITE_THROUGH
#else
    int fd=open(p.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0)throw std::runtime_error("open task journal directory");
    auto rc=fsync(fd);close(fd);
    if(rc!=0)throw std::runtime_error("sync task journal directory");
#endif
}
class Lock {
public:
    explicit Lock(const fs::path& p) {
#ifdef _WIN32
        h_=CreateFileW(p.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(h_==INVALID_HANDLE_VALUE)throw std::runtime_error("task operation is busy");
#else
        fd_=open(p.c_str(),O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd_<0||flock(fd_,LOCK_EX|LOCK_NB)!=0){if(fd_>=0)close(fd_);throw std::runtime_error("task operation is busy");}
#endif
    }
    ~Lock() {
#ifdef _WIN32
        CloseHandle(h_);
#else
        close(fd_);
#endif
    }
    Lock(const Lock&)=delete;
    Lock& operator=(const Lock&)=delete;
private:
#ifdef _WIN32
    HANDLE h_;
#else
    int fd_;
#endif
};
std::string read(const fs::path& p) {
    if(!regular(p))throw CorruptJournal("missing task journal member");
    std::ifstream in(p,std::ios::binary);
    std::string bytes(32769,'\0');in.read(bytes.data(),bytes.size());
    bytes.resize(in.gcount());
    if(in.bad()||bytes.empty()||bytes.size()>32768)throw CorruptJournal("invalid task journal member");
    return bytes;
}
void publish(const fs::path& p,const std::string& raw) {
    if(regular(p)){
        if(read(p)!=raw)throw CorruptJournal("task journal identity conflict");
        return;
    }
    auto partial=p;partial+=".part";
    if(regular(partial))fs::remove(partial);
#ifdef _WIN32
    HANDLE h=CreateFileW(partial.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("create task journal");
    DWORD n=0;
    const bool ok=WriteFile(h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size()&&FlushFileBuffers(h);
    CloseHandle(h);
    if(!ok||!MoveFileExW(partial.c_str(),p.c_str(),MOVEFILE_WRITE_THROUGH))throw std::runtime_error("publish task journal");
#else
    int fd=open(partial.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
    if(fd<0)throw std::runtime_error("create task journal");
    size_t offset=0;
    while(offset<raw.size()){
        const auto n=write(fd,raw.data()+offset,raw.size()-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)break;
        offset+=static_cast<size_t>(n);
    }
    const bool ok=offset==raw.size()&&fsync(fd)==0;
    const auto closed=close(fd);
    if(!ok||closed!=0)throw std::runtime_error("sync task journal member");
#ifdef __ANDROID__
    // Android app data can reject hard links. Publish within the same
    // directory, atomically and without replacing a prior original member.
    if(syscall(SYS_renameat2,AT_FDCWD,partial.c_str(),AT_FDCWD,p.c_str(),RENAME_NOREPLACE)!=0)
        throw std::runtime_error("publish Android task journal");
#else
    if(link(partial.c_str(),p.c_str())!=0)throw std::runtime_error("publish task journal");
    fs::remove(partial);
#endif
    flushDir(p.parent_path());
#endif
}
std::string digest(const std::string& s) {
    unsigned char out[32];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()),s.size(),out);
    return std::string(reinterpret_cast<char*>(out),sizeof(out));
}
template<typename T>T decode(const std::string& raw) {
    T value;
    if(!value.ParseFromString(raw))throw CorruptJournal("invalid task journal protobuf");
    return value;
}
bool committed(wire::AckCode a){return a==wire::ACK_CODE_COMMITTED||a==wire::ACK_CODE_DUPLICATE;}
std::string actionDigest(bool demo) {
    return digest(demo ? "deviceops:lab-demo-recovery:v1" : "slice4:local-proof:v1");
}
// A partial Stop publication also closes the write path. Recovery must
// never delete it in an attempt to repair the journal.
bool stoppedLocally(const fs::path& dir) {
    for (const auto* name : {"stop-latch", "stop-latch.part", "verified-stop", "verified-stop.part"}) {
        std::error_code ec;
        if (fs::symlink_status(dir / name, ec).type() != fs::file_type::not_found)
            return true;
    }
    return false;
}

void latchStop(const fs::path& dir, const std::string& operation) {
    if (!stoppedLocally(dir))
        publish(dir / "stop-latch", "stop-latched-v1\n" + operation + "\n");
}

bool terminalDenial(const grpc::Status& status) {
    switch (status.error_code()) {
        case grpc::StatusCode::PERMISSION_DENIED:
        case grpc::StatusCode::UNAUTHENTICATED:
        case grpc::StatusCode::FAILED_PRECONDITION:
        case grpc::StatusCode::INVALID_ARGUMENT:
        case grpc::StatusCode::NOT_FOUND:
        case grpc::StatusCode::DATA_LOSS:
            return true;
        default:
            return false;
    }
}

bool validClaim(const wire::ClaimReply& claim, const std::string& operation) {
    return committed(claim.code()) && claim.operation_id() == operation &&
           identity(claim.claim_id()) && claim.issued_unix_ms() > 0;
}

std::string firstReport(const wire::ClaimRequest& req, const wire::ClaimReply& claim, wire::Effect effect) {
    const auto content = req.operation_id() + "\n" + claim.claim_id() + "\n";
    wire::OperationReport report;
    report.set_schema_major(1);
    report.set_operation_id(req.operation_id());
    report.set_claim_id(claim.claim_id());
    report.set_generation(req.generation());
    report.set_event_seq(1);
    report.set_effect(effect);
    if (effect != wire::EFFECT_UNKNOWN)
        report.set_evidence_sha256(digest((effect == wire::EFFECT_VERIFIED_STOPPED ? "stopped\n" : "applied\n") + content));
    return report.SerializeAsString();
}

bool offerOK(const wire::OperationOffer& o, bool demo) {
#ifdef _WIN32
    constexpr auto demo_device = "s4-lab-recovery-win";
#elif defined(__ANDROID__)
    constexpr auto demo_device = "s4-lab-recovery-and";
#elif defined(__linux__)
    constexpr auto demo_device = "s4-lab-recovery-linux";
#else
    constexpr auto demo_device = "s4-lab-recovery-mac";
#endif
    if (demo && (o.target().device_id() != demo_device || o.target().resource_id() != "local-demo" ||
                 o.target().generation() != 1 || o.target().action_ordinal() != 1)) return false;
    return identity(o.operation_id())&&identity(o.child_id())&&o.schema_major()==1&&o.has_task()&&o.task().plan_version()==1&&
        o.has_target()&&o.target().generation()>0&&o.target().device_id().rfind("s4-lab-",0)==0&&o.dispatch_fence()>0&&
        o.attempt()>0&&o.action_profile()==(demo ? "lab-demo-recovery" : "local-proof")&&
        o.action_revision()==1&&o.action_sha256()==actionDigest(demo);
}
}
Journal::Journal(fs::path root, DemoExecutor demo):root_(std::move(root)),demo_(std::move(demo)){directory(root_);}
Outcome Journal::run(Transport& t,const wire::OperationOffer& offer,bool stop,const std::function<void(Stage)>& stage) {
    if(!offerOK(offer, bool(demo_)))return Outcome::Hold;
    auto dir=root_/offer.operation_id();directory(dir);Lock l(dir/"lock");
    return drive(t,dir,&offer,stop,stage);
}
Outcome Journal::recover(Transport& t,const std::string& operation,bool stop) {
    if(!identity(operation))return Outcome::Hold;
    const auto dir=root_/operation;
    if(fs::symlink_status(dir).type()!=fs::file_type::directory)return Outcome::Hold;
    Lock l(dir/"lock");
    return drive(t,dir,nullptr,stop,{});
}
std::vector<std::pair<std::string,Outcome>> Journal::recoverPending(Transport& transport,std::size_t maximum) {
    if(maximum==0||maximum>64)throw std::invalid_argument("invalid recovery batch");
    std::vector<std::string> pending;
    for(const auto& item:fs::directory_iterator(root_)){
        const auto id=item.path().filename().string();
        if(!identity(id)||item.symlink_status().type()!=fs::file_type::directory)continue;
        if (demo_ && stoppedLocally(item.path())) continue;
        if(regular(item.path()/"report.pb")||
           (!regular(item.path()/"delivered")&&regular(item.path()/"claim-request.pb")))pending.push_back(id);
    }
    std::sort(pending.begin(),pending.end());
    std::vector<std::pair<std::string,Outcome>> out;
    for(const auto& id:pending){
        if(out.size()==maximum)break;
        out.emplace_back(id,recover(transport,id));
    }
    return out;
}
Outcome Journal::drive(Transport& transport, const fs::path& dir, const wire::OperationOffer* offer, bool stop,
                       const std::function<void(Stage)>& stage) try {
    const auto id = dir.filename().string();
    const bool guarded = bool(demo_);
    if (guarded && stop) latchStop(dir, id);
    if (guarded && stoppedLocally(dir)) return Outcome::Hold;

    const auto delivered = dir / "delivered";
    const auto pending = dir / "report.pb";
    if (!guarded && regular(delivered)) {
        if (regular(pending)) { fs::remove(pending); flushDir(dir); }
        return Outcome::Done;
    }

    const auto reqPath = dir / "claim-request.pb";
    const auto claimPath = dir / "claim.pb";
    const auto intent = dir / "intent";
    const auto launch = dir / "launch";
    const auto proof = dir / "effect";
    const auto accepted = dir / "accepted-report.pb";
    if (guarded) {
        // Do not recover a partial or orphaned record by guessing which Claim
        // should own it. Retain the original files for independent reconciliation.
        if (regular(dir / "claim-request.pb.part") || regular(dir / "claim.pb.part") ||
            regular(dir / "launch.part") ||
            (!regular(reqPath) && regular(claimPath)) ||
            (!regular(claimPath) && (regular(intent) || regular(launch) || regular(proof) ||
                                    regular(pending) || regular(accepted) || regular(delivered))))
            return Outcome::Hold;
    }
    if (!regular(reqPath)) {
        if (!offer) return Outcome::Hold;
        wire::ClaimRequest request;
        request.set_operation_id(id);
        request.set_attempt_key(id);
        request.set_dispatch_fence(offer->dispatch_fence());
        request.set_generation(offer->target().generation());
        request.set_action_sha256(offer->action_sha256());
        publish(reqPath, request.SerializeAsString());
    }
    const auto requestBytes = read(reqPath);
    auto req = decode<wire::ClaimRequest>(requestBytes);
    if (req.operation_id() != id || req.action_sha256() != actionDigest(guarded) ||
        (offer && req.generation() != offer->target().generation()))
        return Outcome::Hold;
    if (guarded && (req.attempt_key() != id || req.generation() != 1 || req.dispatch_fence() == 0 ||
                    (offer && offer->dispatch_fence() != req.dispatch_fence())))
        return Outcome::Hold;

    bool stopRequested = false;
    if (!regular(claimPath)) {
        wire::ClaimReply reply;
        auto status = transport.claim(req, reply, stopRequested);
        if (guarded && (stopRequested || terminalDenial(status))) {
            latchStop(dir, id);
            if (status.ok() && validClaim(reply, id))
                publish(claimPath, reply.SerializeAsString());
            return Outcome::Hold;
        }
        if (!status.ok()) return Outcome::Retry;
        // The local proof profile can adopt a newer Offer only on a
        // definitive stale/expired reply. Recovery keeps the original fence.
        if (!guarded && offer && offer->dispatch_fence() > req.dispatch_fence() &&
            (reply.code() == wire::ACK_CODE_STALE || reply.code() == wire::ACK_CODE_EXPIRED)) {
            fs::remove(reqPath);
            flushDir(dir);
            req.set_dispatch_fence(offer->dispatch_fence());
            publish(reqPath, req.SerializeAsString());
            status = transport.claim(req, reply, stopRequested);
            if (!status.ok()) return Outcome::Retry;
        }
        if (!validClaim(reply, id)) {
            if (guarded) latchStop(dir, id);
            return Outcome::Hold;
        }
        publish(claimPath, reply.SerializeAsString());
        if (stage) stage(Stage::ClaimRecorded);
    }
    const auto claimBytes = read(claimPath);
    const auto claim = decode<wire::ClaimReply>(claimBytes);
    if (!validClaim(claim, id)) return Outcome::Hold;
    const auto content = id + "\n" + claim.claim_id() + "\n";

    const auto wasLaunched = guarded && regular(launch);
    const auto wasApplied = regular(proof);
    if (guarded) {
        for (const auto& file : {intent, launch, proof})
            if (regular(file) && read(file) != content) return Outcome::Hold;
        if ((wasApplied && !wasLaunched) || (wasLaunched && !regular(intent))) return Outcome::Hold;
        const auto expected = firstReport(req, claim, wasApplied ? wire::EFFECT_VERIFIED_SUCCESS : wire::EFFECT_UNKNOWN);
        if (regular(accepted) && (!wasLaunched || read(accepted) != expected)) return Outcome::Hold;
        if (regular(delivered)) {
            if (!regular(accepted) || (regular(pending) && read(pending) != expected)) return Outcome::Hold;
            const auto ack = decode<wire::ReportAck>(read(delivered));
            return committed(ack.code()) && ack.operation_id() == id && ack.event_seq() == 1 &&
                   ack.has_first_received_unix_ms() && ack.first_received_unix_ms() > 0 ? Outcome::Done : Outcome::Hold;
        }
        if ((regular(pending) && (!wasLaunched || read(pending) != expected)) ||
            (!regular(pending) && (regular(accepted) || regular(dir / "report.pb.part"))))
            return Outcome::Hold;
    }

    if (!regular(pending)) {
        const auto stopped = dir / "verified-stop";
        publish(intent, content);
        if (stage) stage(Stage::BeforeEffect);
        const bool wasStopped = regular(stopped);
        if (wasApplied && wasStopped) return Outcome::Hold;
        if (!wasApplied && !wasStopped && !wasLaunched) {
            if (guarded && (stoppedLocally(dir) || read(reqPath) != requestBytes || read(claimPath) != claimBytes))
                return Outcome::Hold;
            wire::ClaimReply replay;
            bool confirmedStop = false;
            const auto status = transport.claim(req, replay, confirmedStop);
            if (guarded && (confirmedStop || terminalDenial(status))) {
                latchStop(dir, id);
                return Outcome::Hold;
            }
            if (!status.ok()) return Outcome::Retry;
            if (!validClaim(replay, id) || (guarded && replay.code() != wire::ACK_CODE_DUPLICATE) ||
                replay.claim_id() != claim.claim_id() || replay.issued_unix_ms() != claim.issued_unix_ms()) {
                if (guarded) latchStop(dir, id);
                return Outcome::Hold;
            }
            stopRequested = stopRequested || confirmedStop;
        }

        const bool cancelled = wasStopped || ((stop || stopRequested) && !wasApplied && !wasLaunched);
        bool verified = wasApplied || !guarded;
        if (guarded && !wasApplied && !wasLaunched) {
            if (stoppedLocally(dir) || read(reqPath) != requestBytes || read(claimPath) != claimBytes)
                return Outcome::Hold;
            // There is still an asynchronous window after the last response.
            // Persist possible launch before invoking the executor, exactly once.
            publish(launch, content);
            verified = demo_(id, claim.claim_id());
        }
        if (cancelled || verified) publish(cancelled ? stopped : proof, content);
        if (stage) stage(Stage::AfterEffect);
        const auto effect = cancelled ? wire::EFFECT_VERIFIED_STOPPED :
                            verified ? wire::EFFECT_VERIFIED_SUCCESS : wire::EFFECT_UNKNOWN;
        publish(pending, firstReport(req, claim, effect));
        if (stage) stage(Stage::ReportPersisted);
    }

    if (guarded && stoppedLocally(dir)) return Outcome::Hold;
    const auto raw = read(pending);
    wire::ReportAck ack;
    const auto status = transport.report(raw, ack);
    if (!status.ok()) return Outcome::Retry;
    if (!committed(ack.code()) || ack.operation_id() != id || ack.event_seq() != 1 ||
        !ack.has_first_received_unix_ms() || ack.first_received_unix_ms() <= 0)
        return Outcome::Hold;
    if (guarded) publish(accepted, raw);
    publish(delivered, ack.SerializeAsString());
    fs::remove(pending);
    flushDir(dir);
    return Outcome::Done;
} catch (const CorruptJournal&) {
    if (demo_) return Outcome::Hold;
    throw;
}
}
