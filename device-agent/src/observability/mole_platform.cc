#include "observability/mole_platform.h"
#include "observability/mole_telemetry.h"

#include <algorithm>
#include <limits>
#include <memory>
#include <string_view>

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#include <wtsapi32.h>
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/ps/IOPowerSources.h>
#include <IOKit/ps/IOPSKeys.h>
#include <mach/mach.h>
#elif defined(__linux__)
#include <cstdio>
#include <unistd.h>
#if !defined(__ANDROID__)
#include <charconv>
#include <filesystem>
#include <fstream>
#if defined(DEVICE_AGENT_LINUX_MOLE_LOGIND) || defined(DEVICE_AGENT_WITH_NETWORKMANAGER) || \
    defined(DEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE)
#define DEVICE_AGENT_HAS_MOLE_LOGIND
#include <cstdlib>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>
#endif
#endif
#endif

namespace device_agent::observability {
namespace {
namespace wire = terminal_agent::v1;

wire::MolePowerPeripherals power_with(wire::MoleAvailability state) {
    wire::MolePowerPeripherals result;
    result.set_power_availability(state);
    // No deployment-approved hardware probe is built into this binary.
    result.set_peripheral_availability(wire::MOLE_AVAILABILITY_UNSUPPORTED);
    return result;
}

wire::MoleDesktop desktop_with(wire::MoleAvailability state) {
    wire::MoleDesktop result;
    result.set_availability(state);
    return result;
}

[[maybe_unused]] wire::MoleDesktop observed_lock(bool locked) {
    auto result = desktop_with(wire::MOLE_AVAILABILITY_AVAILABLE);
    result.set_lock_state(locked ? wire::MOLE_LOCK_STATE_LOCKED : wire::MOLE_LOCK_STATE_UNLOCKED);
    return result;
}

#if defined(__linux__) && !defined(__ANDROID__)
std::optional<std::string> read_power_field(const std::filesystem::path& path) {
    std::ifstream file(path);
    char value[32]{};
    if (!file.getline(value, sizeof(value))) return std::nullopt;
    return std::string(value);
}

std::optional<int> read_power_number(const std::filesystem::path& path) {
    const auto text = read_power_field(path);
    if (!text || text->empty()) return std::nullopt;
    int value = 0;
    const auto end = text->data() + text->size();
    const auto converted = std::from_chars(text->data(), end, value);
    return converted.ec == std::errc{} && converted.ptr == end ? std::optional<int>(value) : std::nullopt;
}

wire::MolePowerPeripherals linux_power() {
    std::error_code error;
    std::filesystem::directory_iterator it("/sys/class/power_supply", error), end;
    if (error == std::errc::permission_denied) return power_with(wire::MOLE_AVAILABILITY_PERMISSION_DENIED);
    if (error) return power_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);

    unsigned entries = 0, batteries = 0;
    bool complete = true, has_mains = false, external = false;
    std::optional<wire::MoleBatteryBucket> bucket;
    for (; it != end && !error && entries < 32; it.increment(error)) {
        ++entries;
        const auto type = read_power_field(it->path() / "type");
        if (!type) {
            complete = false;
        } else if (*type == "Battery") {
            const auto present = read_power_number(it->path() / "present");
            if (present == 0) continue;
            ++batteries;
            if (auto capacity = read_power_number(it->path() / "capacity")) bucket = mole_battery_bucket(*capacity);
        } else if (*type == "Mains" || *type == "USB" || *type == "USB_C" || *type == "Wireless") {
            const auto online = read_power_number(it->path() / "online");
            has_mains |= online == 0 || online == 1;
            external |= online == 1;
            complete &= online == 0 || online == 1;
        } else {
            complete = false;
        }
    }
    complete &= !error && it == end;
    auto result = power_with(wire::MOLE_AVAILABILITY_AVAILABLE);
    if (external) result.set_power_source(wire::MOLE_POWER_SOURCE_EXTERNAL);
    if (complete && !external && has_mains && batteries != 0) result.set_power_source(wire::MOLE_POWER_SOURCE_BATTERY);
    if (complete && batteries == 1 && bucket) result.set_battery_bucket(*bucket);
    if (complete && entries != 0 && batteries == 0) result.set_battery_bucket(wire::MOLE_BATTERY_BUCKET_NOT_APPLICABLE);
    if (!result.has_power_source() && !result.has_battery_bucket()) {
        result.set_power_availability(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    return result;
}

#if defined(DEVICE_AGENT_HAS_MOLE_LOGIND)
wire::MoleDesktop linux_desktop() {
    if (geteuid() == 0 || getuid() != geteuid()) return desktop_with(wire::MOLE_AVAILABILITY_PERMISSION_DENIED);
    char* raw_id = nullptr;
    uid_t user = 0;
    const int lookup = sd_seat_get_active("seat0", &raw_id, &user);
    const std::unique_ptr<char, decltype(&std::free)> id(raw_id, &std::free);
    if (lookup < 0 || !id || user != geteuid() || sd_session_is_remote(id.get()) != 0 ||
        sd_session_is_active(id.get()) != 1) return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    char* raw_type = nullptr;
    const int found_type = sd_session_get_type(id.get(), &raw_type);
    const std::unique_ptr<char, decltype(&std::free)> type(raw_type, &std::free);
    if (found_type < 0 || !type || (std::string_view(type.get()) != "wayland" && std::string_view(type.get()) != "x11")) {
        return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    sd_bus* raw_bus = nullptr;
    const int opened = sd_bus_new(&raw_bus);
    const std::unique_ptr<sd_bus, decltype(&sd_bus_unref)> bus(raw_bus, &sd_bus_unref);
    if (opened < 0 || sd_bus_set_address(bus.get(), "unix:path=/run/dbus/system_bus_socket") < 0 ||
        sd_bus_set_bus_client(bus.get(), 1) < 0 || sd_bus_set_method_call_timeout(bus.get(), 250000) < 0 ||
        sd_bus_start(bus.get()) < 0) {
        return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    sd_bus_message* raw_reply = nullptr;
    const int found = sd_bus_call_method(bus.get(), "org.freedesktop.login1", "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager", "GetSession", nullptr, &raw_reply, "s", id.get());
    const std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)> reply(raw_reply, &sd_bus_message_unref);
    const char* path = nullptr;
    int locked = 0;
    if (found < 0 || sd_bus_message_read(reply.get(), "o", &path) <= 0 || !path ||
        sd_bus_get_property_trivial(bus.get(), "org.freedesktop.login1", path, "org.freedesktop.login1.Session",
            "LockedHint", nullptr, 'b', &locked) < 0 || sd_session_is_active(id.get()) != 1) {
        return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    return observed_lock(locked != 0);
}
#endif
#endif
}  // namespace

wire::MolePowerPeripherals decode_mole_android_power(const MoleAndroidPower& fields) {
    const auto [version, availability, source, bucket, health] = fields;
    const auto failed = power_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    if (version != kMoleSchemaVersion || !wire::MoleAvailability_IsValid(availability) || availability == 0 ||
        !wire::MolePowerSource_IsValid(source) || !wire::MoleBatteryBucket_IsValid(bucket) ||
        !wire::MoleBatteryHealth_IsValid(health) ||
        ((availability == wire::MOLE_AVAILABILITY_AVAILABLE) != (source != 0 || bucket != 0 || health != 0)) ||
        (bucket == wire::MOLE_BATTERY_BUCKET_NOT_APPLICABLE &&
            (source == wire::MOLE_POWER_SOURCE_BATTERY || health != 0))) return failed;
    auto result = power_with(static_cast<wire::MoleAvailability>(availability));
    if (source != 0) result.set_power_source(static_cast<wire::MolePowerSource>(source));
    if (bucket != 0) result.set_battery_bucket(static_cast<wire::MoleBatteryBucket>(bucket));
    if (health != 0) result.set_battery_health(static_cast<wire::MoleBatteryHealth>(health));
    return result;
}

wire::MoleDesktop decode_mole_android_desktop(const MoleAndroidDesktop& fields) {
    const auto [version, availability, lock] = fields;
    if (version != kMoleSchemaVersion || !wire::MoleAvailability_IsValid(availability) || availability == 0 ||
        !wire::MoleLockState_IsValid(lock) || ((availability == wire::MOLE_AVAILABILITY_AVAILABLE) != (lock != 0))) {
        return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    auto result = desktop_with(static_cast<wire::MoleAvailability>(availability));
    if (lock != 0) result.set_lock_state(static_cast<wire::MoleLockState>(lock));
    return result;
}

wire::MolePowerPeripherals mole_platform_power() {
#if defined(_WIN32)
    SYSTEM_POWER_STATUS status{};
    if (!GetSystemPowerStatus(&status)) return power_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    auto result = power_with(wire::MOLE_AVAILABILITY_AVAILABLE);
    const bool no_battery = status.BatteryFlag != 255 && (status.BatteryFlag & 128) != 0;
    if (status.ACLineStatus == 1) result.set_power_source(wire::MOLE_POWER_SOURCE_EXTERNAL);
    else if (status.ACLineStatus == 0 && status.BatteryFlag != 255 && !no_battery) {
        result.set_power_source(wire::MOLE_POWER_SOURCE_BATTERY);
    }
    if (no_battery) result.set_battery_bucket(wire::MOLE_BATTERY_BUCKET_NOT_APPLICABLE);
    else if (auto bucket = mole_battery_bucket(status.BatteryLifePercent)) result.set_battery_bucket(*bucket);
    if (!result.has_power_source() && !result.has_battery_bucket()) result.set_power_source(wire::MOLE_POWER_SOURCE_UNKNOWN);
    return result;
#elif defined(__APPLE__)
    CFTypeRef info = IOPSCopyPowerSourcesInfo();
    if (!info) return power_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    CFArrayRef list = IOPSCopyPowerSourcesList(info);
    auto result = power_with(wire::MOLE_AVAILABILITY_AVAILABLE);
    const auto source = IOPSGetProvidingPowerSourceType(info);
    if (source && CFEqual(source, CFSTR(kIOPSACPowerValue))) result.set_power_source(wire::MOLE_POWER_SOURCE_EXTERNAL);
    else if (source && CFEqual(source, CFSTR(kIOPSBatteryPowerValue))) result.set_power_source(wire::MOLE_POWER_SOURCE_BATTERY);
    if (list) {
        unsigned batteries = 0;
        bool full_list = CFArrayGetCount(list) <= 32;
        std::optional<wire::MoleBatteryBucket> bucket;
        for (CFIndex i = 0; i < std::min<CFIndex>(CFArrayGetCount(list), 32); ++i) {
            const auto dict = IOPSGetPowerSourceDescription(info, CFArrayGetValueAtIndex(list, i));
            if (!dict) {
                full_list = false;
                continue;
            }
            const auto kind = CFDictionaryGetValue(dict, CFSTR(kIOPSTypeKey));
            if (!kind) {
                full_list = false;
                continue;
            }
            if (!CFEqual(kind, CFSTR(kIOPSInternalBatteryType))) continue;
            ++batteries;
            const auto capacity = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, CFSTR(kIOPSCurrentCapacityKey)));
            const auto max_capacity = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, CFSTR(kIOPSMaxCapacityKey)));
            int current = 0, maximum = 0;
            if (capacity && max_capacity && CFGetTypeID(capacity) == CFNumberGetTypeID() &&
                CFGetTypeID(max_capacity) == CFNumberGetTypeID() &&
                CFNumberGetValue(capacity, kCFNumberIntType, &current) &&
                CFNumberGetValue(max_capacity, kCFNumberIntType, &maximum) &&
                maximum > 0 && current >= 0 && current <= maximum) {
                bucket = mole_battery_bucket(static_cast<int>(100LL * current / maximum));
            }
        }
        if (full_list) {
            if (batteries == 1 && bucket) result.set_battery_bucket(*bucket);
            if (batteries == 0 && result.power_source() == wire::MOLE_POWER_SOURCE_EXTERNAL) {
                result.set_battery_bucket(wire::MOLE_BATTERY_BUCKET_NOT_APPLICABLE);
            }
        }
        CFRelease(list);
    }
    CFRelease(info);
    if (!result.has_power_source() && !result.has_battery_bucket()) {
        result.set_power_availability(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    return result;
#elif defined(__linux__) && !defined(__ANDROID__)
    return linux_power();
#else
    return power_with(wire::MOLE_AVAILABILITY_UNSUPPORTED);
#endif
}

wire::MoleDesktop mole_platform_desktop() {
#if defined(_WIN32)
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || session == 0 ||
        session != WTSGetActiveConsoleSessionId()) return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    LPWSTR raw = nullptr;
    DWORD length = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfoEx, &raw, &length)) {
        return desktop_with(GetLastError() == ERROR_ACCESS_DENIED ? wire::MOLE_AVAILABILITY_PERMISSION_DENIED :
            wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    const std::unique_ptr<wchar_t, decltype(&WTSFreeMemory)> data(raw, &WTSFreeMemory);
    if (!raw || length < sizeof(WTSINFOEXW) || session != WTSGetActiveConsoleSessionId()) {
        return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
    }
    const auto* info = reinterpret_cast<const WTSINFOEXW*>(raw);
    if (info->Level == 1 && info->Data.WTSInfoExLevel1.SessionState == WTSActive) {
        const auto flags = info->Data.WTSInfoExLevel1.SessionFlags;
        if (flags == WTS_SESSIONSTATE_LOCK || flags == WTS_SESSIONSTATE_UNLOCK) return observed_lock(flags == WTS_SESSIONSTATE_LOCK);
    }
    return desktop_with(wire::MOLE_AVAILABILITY_TEMPORARILY_UNAVAILABLE);
#elif defined(DEVICE_AGENT_HAS_MOLE_LOGIND)
    return linux_desktop();
#else
    // Running under a console account is not proof of an unlocked desktop.
    return desktop_with(wire::MOLE_AVAILABILITY_UNSUPPORTED);
#endif
}

std::optional<std::uint64_t> mole_self_rss_bytes() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS stats{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &stats, sizeof(stats))) return stats.WorkingSetSize;
#elif defined(__APPLE__)
    mach_task_basic_info_data_t stats{};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, reinterpret_cast<task_info_t>(&stats), &count) == KERN_SUCCESS) {
        return stats.resident_size;
    }
#elif defined(__linux__)
    std::unique_ptr<std::FILE, decltype(&std::fclose)> statm(std::fopen("/proc/self/statm", "r"), &std::fclose);
    unsigned long long pages = 0, rss = 0;
    const auto page_size = sysconf(_SC_PAGESIZE);
    if (statm && page_size > 0 && std::fscanf(statm.get(), "%llu %llu", &pages, &rss) == 2 &&
        rss <= std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(page_size)) {
        return rss * static_cast<std::uint64_t>(page_size);
    }
#endif
    return std::nullopt;
}

}  // namespace device_agent::observability
