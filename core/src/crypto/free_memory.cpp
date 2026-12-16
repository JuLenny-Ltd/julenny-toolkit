#include "crypto/free_memory.h"

#include <cstdio>
#include <fstream>
#include <sstream>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fhe_toolkit::crypto {

std::string format_bytes(std::uint64_t bytes) {
    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;
    constexpr double kMiB = 1024.0 * 1024.0;
    char buf[32];
    if (static_cast<double>(bytes) >= kGiB) {
        std::snprintf(buf, sizeof buf, "%.1f GB", static_cast<double>(bytes) / kGiB);
    } else {
        std::snprintf(buf, sizeof buf, "%.0f MB", static_cast<double>(bytes) / kMiB);
    }
    return buf;
}

namespace {
std::string insufficient_message(std::uint64_t needed, std::uint64_t free) {
    return "not enough free memory for this step: it needs about " + format_bytes(needed) +
           " and " + format_bytes(free) +
           " is free. Close other programs to free memory, then run it again.";
}
}  // namespace

InsufficientMemoryError::InsufficientMemoryError(std::uint64_t needed_bytes,
                                                 std::uint64_t free_bytes)
    : std::runtime_error(insufficient_message(needed_bytes, free_bytes)),
      needed_(needed_bytes),
      free_(free_bytes) {}

std::optional<std::uint64_t> available_memory_bytes() {
#if defined(_WIN32)
    MEMORYSTATUSEX status{};
    status.dwLength = sizeof status;
    if (!GlobalMemoryStatusEx(&status)) return std::nullopt;
    return static_cast<std::uint64_t>(status.ullAvailPhys);
#elif defined(__linux__)
    std::ifstream meminfo("/proc/meminfo");
    std::string line;
    while (std::getline(meminfo, line)) {
        if (line.rfind("MemAvailable:", 0) != 0) continue;
        std::istringstream fields(line.substr(13));
        std::uint64_t kib = 0;
        if (fields >> kib) return kib * 1024;
        return std::nullopt;
    }
    return std::nullopt;
#else
    return std::nullopt;
#endif
}

void require_free_memory(std::uint64_t needed_bytes) {
    const auto free = available_memory_bytes();
    if (free && *free < needed_bytes) throw InsufficientMemoryError(needed_bytes, *free);
}

}  // namespace fhe_toolkit::crypto
