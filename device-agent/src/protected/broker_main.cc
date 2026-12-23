#include <iostream>
#ifndef RS4_LOCAL_CANDIDATE
int main() {
  std::cerr << "START_DISABLED_NOT_PROVEN: real source providers are absent\n";
  return 2;
}
#else
#include "owned_child.hpp"
#include <algorithm>
#include <array>
#include <condition_variable>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <openssl/evp.h>
#include <sqlite3.h>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>

#include <terminal_agent/protected/v1/protected.pb.h>
#include <thread>

#include <vector>

namespace p = terminal_agent::protectedexec::v1;
std::string hash(const std::string &s) {
  unsigned char d[32];
  unsigned n = 0;
  EVP_Digest(s.data(), s.size(), d, &n, EVP_sha256(), nullptr);
  return std::string(reinterpret_cast<char *>(d), n);
}
std::string hex(const std::string &s) {
  std::ostringstream o;
  for (unsigned char c : s)
    o << std::hex << std::setw(2) << std::setfill('0') << int(c);
  return o.str();
}
std::string fileBytes(const std::string &f) {
  std::ifstream i(f, std::ios::binary);
  if (!i)
    throw std::runtime_error("file unavailable");
  return std::string(std::istreambuf_iterator<char>(i), {});
}
bool readExact(int fd, char *b, size_t n) {
  while (n) {
    auto k = protected_platform::read_bytes(fd, b, n);
    if (k <= 0)
      return false;
    b += k;
    n -= k;
  }
  return true;
}
bool readFrame(std::string &s) {
  unsigned char h[4];
  if (!readExact(0, reinterpret_cast<char *>(h), 4))
    return false;
  uint32_t n = (uint32_t(h[0]) << 24) | (uint32_t(h[1]) << 16) |
               (uint32_t(h[2]) << 8) | h[3];
  if (n == 0 || n > 131072)
    throw std::runtime_error("IPC size");
  s.resize(n);
  return readExact(0, s.data(), n);
}
void send(const p::WorkerReply &r) {
  std::string s = r.SerializeAsString();
  uint32_t n = s.size();
  unsigned char h[4] = {
      static_cast<unsigned char>(n >> 24), static_cast<unsigned char>(n >> 16),
      static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)};
  std::cout.write(reinterpret_cast<char *>(h), 4);
  std::cout.write(s.data(), s.size());
  std::cout.flush();
}
struct PersistenceUnknown : std::runtime_error {
  using std::runtime_error::runtime_error;
};
class Worker {
  std::mutex mu;
  std::condition_variable cv;
  sqlite3 *db = nullptr;
  p::WorkerBootstrap cfg;
  bool disabled = false, inbox = false, prepared = false, entered = false,
       canceled = false, cut = false, observed = false, spawnReady = false,
       sourceEnded = false, sealed = false;
  bool holdPrep = false, holdAfter = false, holdHelper = false;
  std::array<bool, 3> done{{false, false, false}};
  std::vector<std::thread> threads;
  std::string g, wire, output;
  int readfd = -1;
  protected_platform::Child child;
  uint64_t seq = 0, boundarySeq = 0, cutSeq = 0, sinks = 0;
  void sql(const std::string &q) {
    char *e = nullptr;
    if (sqlite3_exec(db, q.c_str(), nullptr, nullptr, &e) != SQLITE_OK) {
      std::string s = e ? e : "SQLite unknown";
      sqlite3_free(e);
      throw std::runtime_error(s);
    }
  }
  void save(const char *phase) {
    if (seq >= 32)
      throw PersistenceUnknown("journal capacity");
    seq++;
    sqlite3_stmt *s = nullptr;
    const char *q = "INSERT INTO original VALUES(1,?,?,?,?,?,?,?) ON "
                    "CONFLICT(id) DO UPDATE SET "
                    "phase=excluded.phase,seq=excluded.seq,boundary=excluded."
                    "boundary,cut=excluded.cut,sinks=excluded.sinks";
    if (sqlite3_prepare_v2(db, q, -1, &s, nullptr) != SQLITE_OK)
      throw PersistenceUnknown("prepare");
    sqlite3_bind_blob(s, 1, g.data(), g.size(), SQLITE_TRANSIENT);
    sqlite3_bind_blob(s, 2, wire.data(), wire.size(), SQLITE_TRANSIENT);
    sqlite3_bind_text(s, 3, phase, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 4, seq);
    sqlite3_bind_int64(s, 5, boundarySeq);
    sqlite3_bind_int64(s, 6, cutSeq);
    sqlite3_bind_int64(s, 7, sinks);
    int rc = sqlite3_step(s);
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE)
      throw PersistenceUnknown("commit unknown");
  }
  void work(int index) {
    std::unique_lock<std::mutex> l(mu);
    if (index == 0) {
      cv.wait(l, [&] { return !holdPrep || canceled || disabled; });
      prepared = true;
      return;
    }
    if (index == 1) {
      cv.wait(l, [&] { return entered || canceled || cut || disabled; });
      if (!entered || disabled)
        return;
      cv.wait(l, [&] { return !holdAfter || disabled; });
      if (disabled)
        return;
      struct stat before{}, after{};
      char real[4096];
      if (!realpath(cfg.executable_path().c_str(), real) ||
          std::string(real) != cfg.executable_path() || lstat(real, &before) ||
          !S_ISREG(before.st_mode) || (before.st_mode & 0022) ||
          hex(hash(fileBytes(real))) != cfg.executable_sha256())
        throw std::runtime_error("image binding");
      child.start(cfg.executable_path());
      struct ChildGuard {
        protected_platform::Child &child;
        std::unique_lock<std::mutex> &lock;
        std::condition_variable &cv;
        ~ChildGuard() {
          child.close_input();
          if (!child.waited) {
            if (lock.owns_lock())
              lock.unlock();
            cv.notify_all();
            try {
              child.wait();
            } catch (...) {
            }
          }
        }
      } guard{child, l, cv};
      readfd = child.output;
      spawnReady = true;
      sinks = 1;
      save("MUTATION_STARTED");
      cv.notify_all();
      if (lstat(real, &after) || before.st_dev != after.st_dev ||
          before.st_ino != after.st_ino || before.st_size != after.st_size ||
          hex(hash(fileBytes(real))) != cfg.executable_sha256()) {
        child.close_input();
        throw std::runtime_error("image drift after spawn");
      }
      if (protected_platform::write_bytes(child.input, "START\n", 6) != 6) {
        child.close_input();
        throw std::runtime_error("startup delivery unknown");
      }
      child.close_input();
      l.unlock();
      bool success = child.wait();
      l.lock();
      if (!success)
        throw std::runtime_error("owned child outcome unknown");
      observed = true;
      save("SOURCE_OBSERVED");
      return;
    }
    cv.wait(l, [&] { return spawnReady || sourceEnded; });
    if (!spawnReady)
      return;
    int fd = readfd;
    l.unlock();
    char b[1024];
    std::string text;
    for (;;) {
      auto n = protected_platform::read_bytes(fd, b, sizeof b);
      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0)
        break;
      if (text.size() + n > 8192) {
        protected_platform::close_fd(fd);
        child.output = -1;
        throw std::runtime_error("owned child output bound");
      }
      text.append(b, n);
    }
    protected_platform::close_fd(fd);
    l.lock();
    child.output = -1;
    output = text;
    if (output != "RS4_OWNED_STARTED\n")
      throw std::runtime_error("source output mismatch");
    cv.wait(l, [&] { return !holdHelper || disabled; });
  }
  void launch() {
    for (int n = 0; n < 3; n++)
      threads.emplace_back([this, n] {
        try {
          work(n);
        } catch (...) {
          std::lock_guard<std::mutex> l(mu);
          disabled = true;
          cv.notify_all();
        }
        std::lock_guard<std::mutex> l(mu);
        done[n] = true;
        if (n == 1)
          sourceEnded = true;
        cv.notify_all();
      });
  }
  p::Snapshot snapshot() {
    p::Snapshot s;
    s.set_g(g);
    s.set_original_inbox(inbox);
    s.set_current_effect("UNKNOWN");
    s.set_boundary_sequence(boundarySeq);
    s.set_cut_sequence(cutSeq);
    s.set_sink_calls(sinks);
    if (disabled)
      s.set_stage(p::START_DISABLED);
    else if (sealed)
      s.set_stage(p::RESULT_RECORDED);
    else if (observed)
      s.set_stage(p::SOURCE_OBSERVED);
    else if (entered)
      s.set_stage(p::BOUNDARY_ENTERED);
    else if (cut)
      s.set_stage(p::CUT_RECORDED);
    else if (inbox)
      s.set_stage(p::INBOX_ARMED);
    for (int n = 0; n < 3; n++) {
      auto *m = s.add_members();
      m->set_name(n == 0   ? "PREPARE"
                  : n == 1 ? "BROKER_SOURCE"
                           : "BROKER_HELPER");
      m->set_returned(inbox && done[n]);
    }
    return s;
  }

public:
  explicit Worker(const p::WorkerBootstrap &c)
      : cfg(c), holdPrep(c.hold_prepare()), holdAfter(c.hold_after_boundary()),
        holdHelper(c.hold_helper()) {
    if (c.parent_pid() != protected_platform::parent_pid() ||
        c.nonce().size() != 64 || c.binding_digest().size() != 32 ||
        c.database_path().empty())
      throw std::runtime_error("bootstrap binding");
    if (sqlite3_open_v2(c.database_path().c_str(), &db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK)
      throw std::runtime_error("db open");
    sql("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;");
    sqlite3_stmt *meta = nullptr;
    if (sqlite3_prepare_v2(
            db, "SELECT profile,activation,consumed FROM identity WHERE id=1",
            -1, &meta, nullptr) != SQLITE_OK ||
        sqlite3_step(meta) != SQLITE_ROW)
      throw std::runtime_error("unprovisioned witness");
    auto blobMeta = [&](int n) {
      const char *v = static_cast<const char *>(sqlite3_column_blob(meta, n));
      int z = sqlite3_column_bytes(meta, n);
      return v ? std::string(v, z) : std::string();
    };
    bool matches = blobMeta(0) == c.binding_digest();
    bool consumed = sqlite3_column_int(meta, 2) != 0;
    bool activate = !consumed && !c.activation_token().empty() &&
                    blobMeta(1) == hash(c.activation_token());
    sqlite3_finalize(meta);
    if (!matches)
      throw std::runtime_error("witness profile mismatch");
    disabled = !activate;
    if (activate) {
      sql("UPDATE identity SET consumed=1 WHERE id=1 AND consumed=0;");
      if (sqlite3_changes(db) != 1)
        throw std::runtime_error("activation consumed");
    }
    sql("COMMIT;");
    sqlite3_stmt *s = nullptr;
    sqlite3_prepare_v2(
        db, "SELECT g,wire,seq,boundary,cut,sinks FROM original WHERE id=1", -1,
        &s, nullptr);
    if (sqlite3_step(s) == SQLITE_ROW) {
      disabled = true;
      inbox = true;
      auto blob = [&](int n) {
        const void *p = sqlite3_column_blob(s, n);
        int z = sqlite3_column_bytes(s, n);
        return p ? std::string(static_cast<const char *>(p), z) : std::string();
      };
      g = blob(0);
      wire = blob(1);
      seq = sqlite3_column_int64(s, 2);
      boundarySeq = sqlite3_column_int64(s, 3);
      cutSeq = sqlite3_column_int64(s, 4);
      sinks = sqlite3_column_int64(s, 5);
    }
    sqlite3_finalize(s);
  }
  p::WorkerReply handle(const p::WorkerRequest &r) {
    std::unique_lock<std::mutex> l(mu);
    p::WorkerReply reply;
    reply.set_id(r.id());
    reply.set_pid(protected_platform::current_pid());
    try {
      if (r.nonce() != cfg.nonce() || r.id() == 0 ||
          r.GetReflection()->GetUnknownFields(r).field_count())
        throw std::runtime_error("IPC binding");
      if (r.control() == "query") {
        *reply.mutable_snapshot() = snapshot();
        return reply;
      }
      if (disabled)
        throw std::runtime_error("START_DISABLED");
      if (r.control() == "arm") {
        if (inbox)
          throw std::runtime_error("REPLAY");
        if (cut || canceled || r.g().size() != 32 ||
            hash(r.original_intent()) != r.g() ||
            r.binding_digest() != cfg.binding_digest() ||
            r.canonical_wire().empty())
          throw std::runtime_error("original binding");
        inbox = true;
        g = r.g();
        wire = r.canonical_wire();
        save("B1_INBOX");
        launch();
      } else if (r.control() == "enter") {
        if (!inbox || r.g() != g || !done[0] || entered || cut || canceled)
          throw std::runtime_error("ENTRY_REJECTED");
        entered = true;
        boundarySeq = seq + 1;
        save("B2_BOUNDARY");
        cv.notify_all();
      } else if (r.control() == "record") {
        if (r.g() != g)
          throw std::runtime_error("original required");
        if (sealed)
          throw std::runtime_error("REPLAY");
        if (!observed ||
            !std::all_of(done.begin(), done.end(), [](bool x) { return x; }))
          throw std::runtime_error("ACTUAL_JOIN_PENDING");
        l.unlock();
        for (auto &t : threads)
          if (t.joinable())
            t.join();
        l.lock();
        sealed = true;
        save("B3_RESULT_RECORDED");
      } else if (r.control() == "cut" || r.control() == "cancel") {
        if (!inbox || r.g() != g)
          throw std::runtime_error("original required");
        if (r.control() == "cut") {
          if (cut)
            throw std::runtime_error("REPLAY");
          cut = true;
          cutSeq = seq + 1;
          save("B4_CUT");
        } else {
          canceled = true;
          save("CANCEL_ACK_NOT_JOIN");
        }
        cv.notify_all();
      } else if (r.control() == "fail-write") {
        sql("PRAGMA query_only=ON;");
      } else if (r.control() == "release-prepare") {
        holdPrep = false;
        cv.notify_all();
      } else if (r.control() == "release-after") {
        holdAfter = false;
        cv.notify_all();
      } else if (r.control() == "release-helper") {
        holdHelper = false;
        cv.notify_all();
      } else
        throw std::runtime_error("unknown control");
    } catch (const PersistenceUnknown &e) {
      disabled = true;
      canceled = true;
      cv.notify_all();
      reply.set_error(std::string("PERSISTENCE_UNKNOWN:") + e.what());
    } catch (const std::exception &e) {
      reply.set_error(e.what());
    }
    *reply.mutable_snapshot() = snapshot();
    return reply;
  }
  ~Worker() {
    {
      std::lock_guard<std::mutex> l(mu);
      canceled = true;
      holdPrep = holdAfter = holdHelper = false;
      cv.notify_all();
    }
    for (auto &t : threads)
      if (t.joinable())
        t.join();
    if (db)
      sqlite3_close(db);
  }
};
void provision(const p::WorkerBootstrap &c) {
  if (c.parent_pid() != protected_platform::parent_pid() ||
      c.binding_digest().size() != 32 || c.activation_token().size() != 64)
    throw std::runtime_error("provision grant");
  int fd = open(c.database_path().c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    throw std::runtime_error("provision already exists");
  if (fsync(fd)) {
    protected_platform::close_fd(fd);
    throw std::runtime_error("provision fsync");
  }
  protected_platform::close_fd(fd);
  sqlite3 *d = nullptr;
  if (sqlite3_open_v2(c.database_path().c_str(), &d, SQLITE_OPEN_READWRITE,
                      nullptr) != SQLITE_OK)
    throw std::runtime_error("provision open");
  char *err = nullptr;
  const char *ddl =
      "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE "
      "identity(id INTEGER PRIMARY KEY CHECK(id=1),profile BLOB NOT "
      "NULL,activation BLOB NOT NULL,consumed INTEGER NOT NULL);CREATE TABLE "
      "original(id INTEGER PRIMARY KEY CHECK(id=1),g BLOB,wire BLOB,phase "
      "TEXT,seq INTEGER,boundary INTEGER,cut INTEGER,sinks INTEGER);";
  if (sqlite3_exec(d, ddl, nullptr, nullptr, &err) != SQLITE_OK) {
    sqlite3_free(err);
    sqlite3_close(d);
    throw std::runtime_error("provision schema");
  }
  sqlite3_stmt *q = nullptr;
  sqlite3_prepare_v2(d, "INSERT INTO identity VALUES(1,?,?,0)", -1, &q,
                     nullptr);
  std::string token = hash(c.activation_token());
  sqlite3_bind_blob(q, 1, c.binding_digest().data(), 32, SQLITE_TRANSIENT);
  sqlite3_bind_blob(q, 2, token.data(), 32, SQLITE_TRANSIENT);
  int rc = sqlite3_step(q);
  sqlite3_finalize(q);
  sqlite3_close(d);
  if (rc != SQLITE_DONE)
    throw std::runtime_error("provision commit unknown");
  auto slash = c.database_path().find_last_of('/');
  std::string dir = c.database_path().substr(0, slash);
  fd = open(dir.c_str(), O_RDONLY);
  if (fd < 0 || fsync(fd)) {
    if (fd >= 0)
      protected_platform::close_fd(fd);
    throw std::runtime_error("provision directory fsync");
  }
  protected_platform::close_fd(fd);
}
int main(int argc, char **argv) {
  try {
    protected_platform::binary_stdio();
    std::string raw;
    if (!readFrame(raw))
      return 2;
    p::WorkerBootstrap c;
    if (!c.ParseFromString(raw) ||
        c.GetReflection()->GetUnknownFields(c).field_count())
      return 2;
    if (argc == 2 && std::string(argv[1]) == "--provision") {
      provision(c);
      return 0;
    }
    if (argc != 1)
      return 2;
    Worker w(c);
    p::WorkerReply hello;
    hello.set_pid(protected_platform::current_pid());
    p::WorkerRequest initial;
    initial.set_id(1);
    initial.set_nonce(c.nonce());
    initial.set_control("query");
    *hello.mutable_snapshot() = w.handle(initial).snapshot();
    send(hello);
    while (readFrame(raw)) {
      p::WorkerRequest r;
      if (!r.ParseFromString(raw))
        return 3;
      send(w.handle(r));
    }
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "protected worker unknown: " << e.what() << "\n";
    return 2;
  }
}
#endif
