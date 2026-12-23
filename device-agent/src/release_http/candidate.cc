#include "release_http/candidate.h"

#include <atomic>
#include <charconv>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

#include <sqlite3.h>

namespace device_agent::release_http {
namespace {

void require(bool allowed) {
    if (!allowed) {
        throw std::runtime_error("managed release denied or held");
    }
}

bool identifier(const std::string& value) {
    static const std::regex pattern("[A-Za-z0-9][A-Za-z0-9._-]{0,95}");
    return std::regex_match(value, pattern);
}

bool hex(const std::string& value, std::size_t size) {
    return value.size() == size && value.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::int64_t positive(const std::string& text) {
    std::int64_t result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
            result > 0 && std::to_string(result) == text);
    return result;
}

bool direct_url(const std::string& url) {
    const auto path = url.find('/', 8);
    return url.size() <= 2048 && url.compare(0, 8, "https://") == 0 &&
           path != std::string::npos && path > 8 && url.find_first_of("@?#\\") == std::string::npos;
}

std::string target_key(const TargetFacts& target) {
    return target.tenant + "/" + target.site + "/" + target.device + "/" +
           target.app + "/" + target.build + "/" + target.boot;
}

std::string target_key(const Delivery& d) {
    return d.tenant + "/" + d.site + "/" + d.device + "/" + d.app + "/" + d.build + "/" + d.boot;
}

void check_target(const Delivery& d, const TargetFacts& target) {
    require(target.online && target_key(d) == target_key(target) &&
            d.before_version == target.version && d.before_instance == target.app_instance &&
            target.platform == "windows-11-arm64" && target.launcher == d.launcher);
}

void check_artifact(const Delivery& d, const ArtifactEvidence& artifact) {
    require(artifact.trusted_tls && artifact.sealed_file && artifact.direct_http &&
            artifact.final_url == d.url && artifact.sha256 == d.sha256 &&
            artifact.signer == d.signer && artifact.size == d.size);
}

void sql(sqlite3* db, const char* command) {
    if (sqlite3_exec(db, command, nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db));
    }
}

class Transaction {
public:
    explicit Transaction(sqlite3* db) : db_(db) { sql(db_, "BEGIN IMMEDIATE"); }
    ~Transaction() { if (!committed_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr); }
    void commit() {
        sql(db_, "COMMIT");
        committed_ = true;
    }
private:
    sqlite3* db_;
    bool committed_ = false;
};

class Statement {
public:
    Statement(sqlite3* db, const char* command) {
        require(sqlite3_prepare_v2(db, command, -1, &statement_, nullptr) == SQLITE_OK);
    }
    ~Statement() { sqlite3_finalize(statement_); }
    void bind(int pos, const std::string& value) {
        require(sqlite3_bind_text(statement_, pos, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) == SQLITE_OK);
    }
    void bind(int pos, std::int64_t value) { require(sqlite3_bind_int64(statement_, pos, value) == SQLITE_OK); }
    bool row() {
        const auto result = sqlite3_step(statement_);
        require(result == SQLITE_ROW || result == SQLITE_DONE);
        return result == SQLITE_ROW;
    }
    void done() { require(!row()); }
    std::int64_t number(int pos) const { return sqlite3_column_int64(statement_, pos); }
    std::string text(int pos) const {
        const auto* bytes = reinterpret_cast<const char*>(sqlite3_column_text(statement_, pos));
        return bytes ? std::string(bytes, sqlite3_column_bytes(statement_, pos)) : std::string{};
    }
private:
    sqlite3_stmt* statement_ = nullptr;
};

void check_fence(sqlite3* db, const Delivery& d) {
    Statement stmt(db, "SELECT scope,owner_epoch,resource_epoch,freeze FROM fence WHERE singleton=1");
    require(stmt.row() && stmt.text(0) == target_key(d) && stmt.number(1) == d.owner_epoch &&
            stmt.number(2) == d.resource_epoch && stmt.number(3) == 0);
}

void check_frozen(sqlite3* db, const Delivery& d, std::int64_t version) {
    Statement stmt(db, "SELECT scope,owner_epoch,resource_epoch,freeze FROM fence WHERE singleton=1");
    require(version > 0 && stmt.row() && stmt.text(0) == target_key(d) && stmt.number(1) == d.owner_epoch &&
            stmt.number(2) == d.resource_epoch && stmt.number(3) == version);
}

std::string exit_outcome(const Exit& exit) {
    if (exit.restart_pending || exit.code == 3010) return "REBOOT_REQUIRED";
    if (!exit.quiescent) return "OUTCOME_UNKNOWN";
    if (exit.timed_out) return "NEEDS_ATTENDED";
    return exit.code == 0 ? "INSTALLED" : "INSTALL_FAILED";
}

}  // namespace

Delivery parse_fixture_frame(const std::string& frame) {
    require(!frame.empty() && frame.size() <= 8192 && frame.back() == '\n');
    std::istringstream reader(frame);
    std::vector<std::string> fields;
    for (std::string field; std::getline(reader, field);) {
        require(!field.empty());
        for (unsigned char c : field) require(c >= 33 && c <= 126);
        fields.push_back(std::move(field));
    }
    require(fields.size() == 30 && fields[0] == "release_http_wp2" && fields[1] == "HTTP_ONLY" &&
            fields[2] == "windows-11-arm64");
    for (std::size_t i = 3; i <= 18; ++i) require(identifier(fields[i]));
    require(direct_url(fields[19]) && hex(fields[20], 64) && identifier(fields[22]) &&
            hex(fields[23], 64) && hex(fields[24], 64));
    const auto download_ms = positive(fields[28]);
    const auto soft_timeout_ms = positive(fields[29]);
    require(download_ms <= 300000 && soft_timeout_ms <= 120000);
    return {frame, fields[3], fields[4], fields[5], fields[6], fields[7], fields[8], fields[9],
            fields[10], fields[11], fields[12], fields[13], fields[14], fields[15], fields[16], fields[17],
            fields[18], fields[19], fields[20], fields[22], fields[23], fields[24], positive(fields[21]),
            positive(fields[25]), positive(fields[26]), positive(fields[27]), download_ms, soft_timeout_ms};
}

Journal::Journal(const std::string& file) {
    try {
        require(sqlite3_open_v2(file.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) == SQLITE_OK);
        require(sqlite3_busy_timeout(db_, 2000) == SQLITE_OK);
        sql(db_, "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON;");
        sql(db_, "CREATE TABLE IF NOT EXISTS fence(singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                 "scope TEXT NOT NULL, owner_epoch INTEGER NOT NULL, resource_epoch INTEGER NOT NULL, freeze INTEGER NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS operation(id TEXT PRIMARY KEY, wire TEXT NOT NULL, phase TEXT NOT NULL,"
                 "received INTEGER NOT NULL, last_ms INTEGER NOT NULL, claim TEXT UNIQUE, outcome TEXT, quiescent INTEGER NOT NULL DEFAULT 0);");
    } catch (...) {
        sqlite3_close(db_);
        throw;
    }
}

Journal::~Journal() { sqlite3_close(db_); }

void Journal::provision(const TargetFacts& target, std::int64_t owner, std::int64_t resource) {
    require(owner > 0 && resource > 0 && identifier(target.tenant) && identifier(target.site) &&
            identifier(target.device) && identifier(target.app) && identifier(target.build) && identifier(target.boot));
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    Statement old(db_, "SELECT scope,owner_epoch,resource_epoch,freeze FROM fence WHERE singleton=1");
    const auto key = target_key(target);
    if (old.row()) {
        require(old.text(0) == key);
        if (owner == old.number(1) && resource == old.number(2)) return;
        require(old.number(3) > 0 && owner >= old.number(1) && resource >= old.number(2));
        Statement pending(db_, "SELECT id FROM operation WHERE phase='claimed' OR (phase='done' AND quiescent=0) LIMIT 1");
        require(!pending.row());
    }
    Statement save(db_, "INSERT INTO fence VALUES(1,?,?,?,0) ON CONFLICT(singleton) DO UPDATE "
                        "SET owner_epoch=excluded.owner_epoch,resource_epoch=excluded.resource_epoch,freeze=0");
    save.bind(1, key);
    save.bind(2, owner);
    save.bind(3, resource);
    save.done();
    tx.commit();
}

DownloadRequest Journal::receive(const Delivery& d, const TargetFacts& target, std::int64_t now_ms) {
    check_target(d, target);
    require(now_ms > 0 && now_ms < d.deadline_ms);
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    check_fence(db_, d);
    Statement active(db_, "SELECT id FROM operation WHERE id=? OR phase IN ('received','downloaded','intent','claimed') OR "
                          "(phase='done' AND quiescent=0) LIMIT 1");
    active.bind(1, d.operation);
    require(!active.row());
    Statement add(db_, "INSERT INTO operation(id,wire,phase,received,last_ms) VALUES(?,?,'received',?,?)");
    add.bind(1, d.operation);
    add.bind(2, d.frame);
    add.bind(3, now_ms);
    add.bind(4, now_ms);
    add.done();
    tx.commit();
    DownloadRequest request;
    request.url = d.url;
    request.expected_sha256 = d.sha256;
    request.file_size = d.size;
    request.batch_id = d.batch;
    request.file_id = d.artifact;
    request.command_id = d.command;
    request.file_type = "windows_app";
    return request;
}

void Journal::downloaded(const Delivery& d, const ArtifactEvidence& artifact, std::int64_t now_ms) {
    check_artifact(d, artifact);
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    check_fence(db_, d);
    Statement change(db_, "UPDATE operation SET phase='downloaded',last_ms=? WHERE id=? AND wire=? "
                          "AND phase IN ('received','downloaded') AND last_ms<=? AND received>=?");
    require(now_ms > 0 && now_ms < d.deadline_ms);
    change.bind(1, now_ms);
    change.bind(2, d.operation);
    change.bind(3, d.frame);
    change.bind(4, now_ms);
    change.bind(5, now_ms-d.download_ms);
    change.done();
    require(sqlite3_changes(db_) == 1);
    tx.commit();
}

std::string Journal::intend(const Delivery& d, const TargetFacts& target,
                            const ArtifactEvidence& artifact, std::int64_t now_ms) {
    check_target(d, target);
    check_artifact(d, artifact);
    require(now_ms > 0 && now_ms < d.deadline_ms);
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    check_fence(db_, d);
    Statement save(db_, "UPDATE operation SET phase='intent',last_ms=? WHERE id=? AND wire=? "
                        "AND phase IN ('downloaded','intent') AND last_ms<=?");
    save.bind(1, now_ms);
    save.bind(2, d.operation);
    save.bind(3, d.frame);
    save.bind(4, now_ms);
    save.done();
    require(sqlite3_changes(db_) == 1);
    tx.commit();
    return d.attempt;
}

std::string Journal::execute(const Delivery& d, const StartClaim& claim, const TargetFacts& target,
                             const ArtifactEvidence& artifact, std::int64_t now_ms,
                             const std::function<Exit()>& installer) {
    require(claim.command_frame == d.frame && hex(claim.id, 32));
    {
        std::lock_guard lock(mutex_);
        Transaction tx(db_);
        Statement previous(db_, "SELECT wire,phase,claim,outcome,last_ms FROM operation WHERE id=?");
        previous.bind(1, d.operation);
        require(previous.row() && previous.text(0) == d.frame);
        const auto phase = previous.text(1);
        if (phase == "done" || phase == "claimed") {
            require(previous.text(2) == claim.id);
            return phase == "done" ? previous.text(3) : "OUTCOME_UNKNOWN";
        }
        check_fence(db_, d);
        check_target(d, target);
        check_artifact(d, artifact);
        require(phase == "intent" && now_ms >= previous.number(4) && installer &&
                claim.issued_ms > 0 && claim.issued_ms <= now_ms && now_ms < claim.expires_ms &&
                claim.expires_ms <= d.deadline_ms && claim.expires_ms-claim.issued_ms <= 10000);
        Statement reserve(db_, "UPDATE operation SET phase='claimed',claim=?,last_ms=? WHERE id=?");
        reserve.bind(1, claim.id);
        reserve.bind(2, now_ms);
        reserve.bind(3, d.operation);
        reserve.done();
        tx.commit();
    }

    const auto exit = installer();
    const auto outcome = exit_outcome(exit);
    {
        std::lock_guard lock(mutex_);
        Transaction tx(db_);
        Statement done(db_, "UPDATE operation SET phase='done',outcome=?,quiescent=? "
                            "WHERE id=? AND claim=? AND phase='claimed'");
        done.bind(1, outcome);
        done.bind(2, static_cast<std::int64_t>(exit.quiescent && !exit.restart_pending && exit.code != 3010));
        done.bind(3, d.operation);
        done.bind(4, claim.id);
        done.done();
        require(sqlite3_changes(db_) == 1);
        tx.commit();
    }
    return outcome;
}

void Journal::freeze(std::int64_t owner, std::int64_t resource, std::int64_t version) {
    require(owner > 0 && resource > 0 && version > 0);
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    Statement stop(db_, "UPDATE fence SET freeze=? WHERE singleton=1 AND owner_epoch=? AND resource_epoch=? AND freeze IN (0,?)");
    stop.bind(1, version);
    stop.bind(2, owner);
    stop.bind(3, resource);
    stop.bind(4, version);
    stop.done();
    require(sqlite3_changes(db_) == 1);
    // No local execution claim exists for these rows. Seal their original
    // identity so a later owner cannot reuse a partially staged command.
    sql(db_, "UPDATE operation SET phase='cancelled',quiescent=1 WHERE phase IN ('received','downloaded','intent')");
    tx.commit();
}

std::string Journal::receipt(const Delivery& d, const std::string& claim_id) {
    std::lock_guard lock(mutex_);
    Statement read(db_, "SELECT phase,outcome FROM operation WHERE id=? AND wire=? AND claim=?");
    read.bind(1, d.operation);
    read.bind(2, d.frame);
    read.bind(3, claim_id);
    require(read.row());
    return read.text(0) == "done" ? read.text(1) : "OUTCOME_UNKNOWN";
}

Tail Journal::frozen_tail(const Delivery& d, std::int64_t version) {
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    check_frozen(db_, d, version);
    Statement read(db_, "SELECT wire,phase,claim,quiescent FROM operation WHERE id=?");
    read.bind(1, d.operation);
    if (!read.row()) return {"absent", "", true};
    require(read.text(0) == d.frame);
    return {read.text(1), read.text(2), read.number(3) == 1};
}

void Journal::reconcile_frozen_tail(const Delivery& d, std::int64_t version, const std::string& claim_id,
                                   const TargetFacts& observed, bool no_owned_work) {
    const bool before = observed.version == d.before_version && observed.app_instance == d.before_instance;
    const bool after = observed.version == d.version && observed.app_instance != d.before_instance;
    require(no_owned_work && observed.online && target_key(observed) == target_key(d) &&
            identifier(observed.app_instance) && (before || after));
    std::lock_guard lock(mutex_);
    Transaction tx(db_);
    check_frozen(db_, d, version);
    Statement seal(db_, "UPDATE operation SET phase='done',outcome=COALESCE(outcome,'OUTCOME_UNKNOWN'),quiescent=1 "
                        "WHERE id=? AND wire=? AND claim=? AND (phase='claimed' OR (phase='done' AND outcome='OUTCOME_UNKNOWN'))");
    seal.bind(1, d.operation);
    seal.bind(2, d.frame);
    seal.bind(3, claim_id);
    seal.done();
    require(sqlite3_changes(db_) == 1);
    tx.commit();
}

void stage_http(std::shared_ptr<Journal> journal, IDownloadManager& http,
                Delivery delivery, TargetFacts target, std::string staging_directory,
                std::function<std::int64_t()> clock,
                std::function<ArtifactEvidence(const DownloadRequest&)> verify,
                std::function<void(std::string)> complete) {
    require(journal && clock && verify && complete && !staging_directory.empty());
    auto request = journal->receive(delivery, target, clock());
    request.dest_path = std::move(staging_directory);
    auto settled = std::make_shared<std::atomic_bool>(false);
    http.download(request, nullptr,
        [journal, delivery = std::move(delivery), target = std::move(target), request, settled,
         clock = std::move(clock), verify = std::move(verify), complete = std::move(complete)](
                bool ok, const std::string&, const DownloadCompletionTelemetry& telemetry) {
            if (settled->exchange(true)) return;
            std::string intent;
            try {
                require(ok && telemetry.peer_bytes == 0 && telemetry.web_seed_bytes == 0);
                const auto evidence = verify(request);
                journal->downloaded(delivery, evidence, clock());
                intent = journal->intend(delivery, target, evidence, clock());
            } catch (const std::exception&) {
                // The original download stays in the journal for fence/drain.
            }
            complete(std::move(intent));
        });
}

}  // namespace device_agent::release_http
