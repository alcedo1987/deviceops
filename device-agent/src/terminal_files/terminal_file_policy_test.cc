#include "terminal_files/policy.h"
#include "terminal_files/terminal_file_test_fixture.h"

#include <limits>

using namespace device_agent::terminal_files;

int main() try {
    TERMINAL_REQUIRE(ValidRoot("/opt/example-fixture/logs", Platform::Linux));
    TERMINAL_REQUIRE(ValidRoot("/data/user/0/org.example/files/logs", Platform::Android));
    TERMINAL_REQUIRE(ValidRoot(R"(D:\LocalBusiness\中文记录)", Platform::Windows));
    for (const std::string root : {"", "/", "/tmp", "/opt", "../logs", "/etc/../logs", "/data//logs",
                                  "/org/logs/", "/proc/self/fd", "/sys/logs", "/data/system/logs",
                                  "/var/lib/dpkg/logs", "/srv/.ssh/log", "/srv/credentials/log",
                                  "/srv/~/log", "/srv/a\\b", "/srv/a:\n", "/srv/a\x7f"}) {
        TERMINAL_REQUIRE(!ValidRoot(root, Platform::Linux));
    }
    for (const std::string root : {R"(C:\)", R"(\server\share\logs)", R"(\\?\C:\Logs)",
                                  R"(C:logs)", R"(C:\logs\part:stream)", R"(C:\logs\..)",
                                  R"(C:\logs\file~1)", R"(C:\Logs\AUX.ini)", R"(C:\Logs\COM1)",
                                  R"(C:\Logs\LPT².txt)", R"(C:\Logs\Trailing.)", R"(C:\Logs\Trailing )",
                                  R"(C:\Windows\Logs)", R"(C:\Users)", R"(C:\ProgramData)"}) {
        TERMINAL_REQUIRE(!ValidRoot(root, Platform::Windows));
    }
    TERMINAL_REQUIRE(!ValidRoot("/opt/deviceops/fixture", Platform::Unsupported));
    TERMINAL_REQUIRE(SameRoot(R"(C:\Logs\Device)", R"(c:\logs\device)", Platform::Windows));
    TERMINAL_REQUIRE(!SameRoot("/tmp/Device", "/tmp/device", Platform::Linux));

    for (const std::string file : {"screen.LOG", "报告.log", "eligible.2026.txt"}) TERMINAL_REQUIRE(SafeFileName(file));
    for (const auto& file : std::vector<std::string>{"", ".", "..", ".hidden.log", " logs.log", "cut.log ", "data/other.log",
                                  "x\\y.log", "a:stream.log", "AUX.log", "COM1.txt", "⛄️.log.",
                                  "too-long:" + std::string(255, 'x'), std::string("\xff.log", 5)}) {
        TERMINAL_REQUIRE(!SafeFileName(file));
    }
    TERMINAL_REQUIRE(MatchesExtension("release.LOG", {"*.log"}));
    TERMINAL_REQUIRE(!MatchesExtension("release.log.tmp", {"*.log"}));
    TERMINAL_REQUIRE(!MatchesExtension(".log", {"*.log"}));

    std::u32string query;
    TERMINAL_REQUIRE(DecodeQuery("日志?.LOG", query));
    TERMINAL_REQUIRE(MatchesQuery("日志甲.log", query));
    TERMINAL_REQUIRE(!MatchesQuery("日志甲乙.log", query));
    TERMINAL_REQUIRE(DecodeQuery("报告", query) && MatchesQuery("当天报告.log", query));
    TERMINAL_REQUIRE(DecodeQuery("*boot?*.log", query) && MatchesQuery("restart-boot2-debug.log", query));
    TERMINAL_REQUIRE(!DecodeQuery("../*secret", query));
    TERMINAL_REQUIRE(!DecodeQuery(std::string(101, 'x'), query));
    std::string unicode;
    for (int i = 0; i != 100; ++i) unicode += "码";
    TERMINAL_REQUIRE(DecodeQuery(unicode, query));
    TERMINAL_REQUIRE(!DecodeQuery(unicode + "码", query));
    TERMINAL_REQUIRE(!DecodeQuery(std::string("\xed\xa0\x80", 3), query));

    Policy policy{"6b70a3aa-f43a-439d-af20-1e267418a20c", 9, "/opt/deviceops/logs", {"*.log", "*.txt"}, kMaxBytes};
    TERMINAL_REQUIRE(ValidUUID(policy.id));
    TERMINAL_REQUIRE(!ValidUUID("00000000-0000-0000-0000-000000000000"));
    TERMINAL_REQUIRE(ValidPolicy(policy, Platform::Linux));
    auto other = policy;
    std::swap(other.extensions.front(), other.extensions.back());
    TERMINAL_REQUIRE(EqualPolicy(policy, other, Platform::Linux));
    other.max_bytes = kMaxBytes + 1;
    TERMINAL_REQUIRE(!ValidPolicy(other, Platform::Linux));
    other = policy;
    other.extensions.push_back("*.log");
    TERMINAL_REQUIRE(!ValidPolicy(other, Platform::Linux));
    other.extensions.back() = "*.LOG";
    TERMINAL_REQUIRE(!ValidPolicy(other, Platform::Linux));
    other.extensions.pop_back();
    other.revision = std::numeric_limits<std::uint64_t>::max();
    TERMINAL_REQUIRE(!ValidPolicy(other, Platform::Linux));
    std::cout << "terminal file policy vectors passed\n";
}
catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
