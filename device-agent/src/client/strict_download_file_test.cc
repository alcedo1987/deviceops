#include "client/strict_download_file.h"
#include <cassert>
#include <filesystem>
#include <fstream>

int main() {
    using namespace device_agent::strict_download;
    using Result = Directory::Result;
    namespace fs = std::filesystem;
    auto name = (fs::temp_directory_path() / "deviceops-download-XXXXXX").string();
    assert(mkdtemp(name.data()) != nullptr);
    Directory dir(name.c_str());
    const std::string id = "12345678-1234-1234-1234-123456789abc";
    const auto dest = fs::path(name) / (id + ".txt");
    const auto sha = digest("abc");
    assert(dir.ready());
    {
        Directory competing(name.c_str());
        assert(competing.try_lock());
        assert(!dir.try_lock());
    }
    assert(dir.try_lock());
    assert(dir.publish("../unsafe", "abc", sha) == Result::integrity);
    assert(dir.publish(id, "bad", sha) == Result::integrity);
    assert(!fs::exists(dest));
    fs::create_symlink("missing", dest);
    assert(dir.publish(id, "abc", sha) == Result::conflict);
    assert(fs::is_symlink(dest));
    fs::remove(dest);
    std::ofstream(dest) << "old";
    assert(dir.publish(id, "abc", sha) == Result::conflict);
    std::string saved;
    std::ifstream(dest) >> saved;
    assert(saved == "old");
    fs::remove(dest);
    assert(dir.publish(id, "abc", sha) == Result::ok);
    assert(fs::hard_link_count(dest) == 2);
    assert(Directory(name.c_str()).publish(id, "abc", sha) == Result::ok);
    dir.acknowledged(id);
    assert(fs::hard_link_count(dest) == 1);
    assert(dir.publish(id, "abc", sha) == Result::conflict);
    assert(fs::status(dest).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
    fs::remove_all(name);
}
