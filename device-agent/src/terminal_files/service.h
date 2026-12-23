#pragma once

#include "terminal_files/archive.h"

#include <chrono>

namespace device_agent::terminal_files {

using Cancel = std::function<bool()>;

struct ListRequest {
    std::string listing_id;
    Policy policy;
    std::string query;
    std::uint32_t max_entries = 0;
    std::int64_t deadline_unix_ms = 0;
    std::int64_t entry_expires_unix_ms = 0;
};

struct PackRequest {
    std::string listing_id;
    Policy policy;
    std::vector<std::string> entry_ids;
    Encoding encoding = Encoding::Unspecified;
    std::int64_t deadline_unix_ms = 0;
    std::uint64_t max_bytes = 0;
};

struct ListResult {
    Error error = Error::None;
    std::vector<Entry> entries;
    bool truncated = false;
};

struct PackResult {
    Error error = Error::None;
    std::vector<Entry> manifest;
    std::shared_ptr<Artifact> artifact;
};

class Service {
public:
    Service(std::vector<std::string> allowed_roots, std::string spool_dir);
    ~Service();
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    bool Ready() const;
    ListResult List(const ListRequest& request, Cancel cancel = {});
    PackResult Pack(const PackRequest& request, Cancel cancel = {});
    void Clear();

private:
    friend struct ServicePackDeadlineTest;
    PackResult PackWithClock(const PackRequest& request, Cancel cancel,
                             std::chrono::steady_clock::time_point (*now)());

    struct State;
    std::unique_ptr<State> state_;
};

}  // namespace device_agent::terminal_files
