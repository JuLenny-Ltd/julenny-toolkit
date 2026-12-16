#ifndef FHE_TOOLKIT_CRYPTO_FREE_MEMORY_H
#define FHE_TOOLKIT_CRYPTO_FREE_MEMORY_H

// Free-memory check before a step that needs a lot of memory, so the step
// stops at once with a plain message instead of slowing the machine to a
// crawl or failing half-way.

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

namespace fhe_toolkit::crypto {

class InsufficientMemoryError : public std::runtime_error {
public:
    InsufficientMemoryError(std::uint64_t needed_bytes, std::uint64_t free_bytes);

    std::uint64_t needed_bytes() const noexcept { return needed_; }
    std::uint64_t free_bytes() const noexcept { return free_; }

private:
    std::uint64_t needed_;
    std::uint64_t free_;
};

// Physical memory the system can give a process now without paging
// (Windows: GlobalMemoryStatusEx ullAvailPhys; Linux: MemAvailable in
// /proc/meminfo). nullopt where the system does not say.
std::optional<std::uint64_t> available_memory_bytes();

// Throws InsufficientMemoryError when the system reports less available
// memory than needed_bytes. Does nothing where the system does not report it.
void require_free_memory(std::uint64_t needed_bytes);

// "1.4 GB" style text for messages.
std::string format_bytes(std::uint64_t bytes);

}  // namespace fhe_toolkit::crypto

#endif
