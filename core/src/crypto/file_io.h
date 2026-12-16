#ifndef FHE_TOOLKIT_CRYPTO_FILE_IO_H
#define FHE_TOOLKIT_CRYPTO_FILE_IO_H

// Buffered binary file streams for reading and writing key files directly,
// without a whole in-memory copy of the file.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace fhe_toolkit::crypto::detail {

// Large buffer: key files are hundreds of MB to GB and cereal reads and
// writes them in small pieces.
inline constexpr std::size_t kFileBufferBytes = std::size_t{1} << 20;

// Every output is written under this suffix first and renamed into place once
// complete. The name is the toolkit's own, so the cleanup below can never
// touch another program's file (".partial" and ".part" are common elsewhere).
inline constexpr const char* kPartialSuffix = ".julenny-partial";

// A half-written file this old cannot belong to a step still running.
inline constexpr std::chrono::hours kStalePartialAge{24};

inline std::filesystem::path partial_path(const std::filesystem::path& path) {
    auto partial = path;
    partial += kPartialSuffix;
    return partial;
}

// Removes the half-written files an interrupted step left in path's folder.
// A step that ends in an error removes its own, but a hard kill (out of
// memory, Ctrl+C, a crash) cannot, and those files can be several GB. Only
// files with the toolkit's suffix that have not changed for a day are
// removed; anything that goes wrong here is ignored.
inline void remove_stale_partials(const std::filesystem::path& path) {
    namespace fs = std::filesystem;
    const fs::path dir = path.has_parent_path() ? path.parent_path() : fs::path(".");
    const auto suffix = fs::path(kPartialSuffix).native();
    const auto cutoff = fs::file_time_type::clock::now() - kStalePartialAge;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code e;
        if (!it->is_regular_file(e) || e) continue;
        const auto& name = it->path().filename().native();
        if (name.size() <= suffix.size() || !name.ends_with(suffix)) continue;
        const auto written = it->last_write_time(e);
        if (e || written >= cutoff) continue;
        fs::remove(it->path(), e);
    }
}

class InputFile {
public:
    explicit InputFile(const std::filesystem::path& path) : buffer_(kFileBufferBytes) {
        in_.open(path, std::ios::binary);
        if (!in_) throw std::runtime_error("cannot open for reading: " + path.string());
        // After open() and before any read: MSVC ignores a buffer set on a
        // stream with no file open, libstdc++ accepts it either way.
        in_.rdbuf()->pubsetbuf(buffer_.data(), static_cast<std::streamsize>(buffer_.size()));
        std::error_code ec;
        size_ = std::filesystem::file_size(path, ec);
        if (ec) size_ = 0;
    }
    InputFile(const InputFile&) = delete;
    InputFile& operator=(const InputFile&) = delete;

    std::istream& stream() { return in_; }
    std::uint64_t size() const noexcept { return size_; }

private:
    std::vector<char> buffer_;  // declared before the stream: it must outlive it
    std::ifstream in_;
    std::uint64_t size_ = 0;
};

// Writes to <path>.julenny-partial and renames it to <path> on commit(), so a
// step that fails part-way (out of memory, a full disk, a bad input) never
// leaves a file that looks finished. Without commit() the partial file is
// removed.
class OutputFile {
public:
    explicit OutputFile(std::filesystem::path path)
        : path_(std::move(path)), partial_(partial_path(path_)), buffer_(kFileBufferBytes) {
        remove_stale_partials(path_);
        out_.open(partial_, std::ios::binary | std::ios::trunc);
        if (!out_) throw std::runtime_error("cannot open for writing: " + path_.string());
        // After open() and before any write, as in InputFile.
        out_.rdbuf()->pubsetbuf(buffer_.data(), static_cast<std::streamsize>(buffer_.size()));
    }
    OutputFile(const OutputFile&) = delete;
    OutputFile& operator=(const OutputFile&) = delete;

    ~OutputFile() {
        if (committed_) return;
        out_.close();
        std::error_code ignored;
        std::filesystem::remove(partial_, ignored);
    }

    std::ostream& stream() { return out_; }

    // Returns the size of the finished file.
    std::uint64_t commit() {
        out_.flush();
        out_.close();
        if (!out_) throw std::runtime_error("write failed (is the disk full?): " + path_.string());
        std::error_code ec;
        std::filesystem::rename(partial_, path_, ec);
        if (ec) throw std::runtime_error("write failed: " + path_.string() + ": " + ec.message());
        committed_ = true;
        return std::filesystem::file_size(path_);
    }

private:
    std::filesystem::path path_;
    std::filesystem::path partial_;
    std::vector<char> buffer_;  // declared before the stream: it must outlive it
    std::ofstream out_;
    bool committed_ = false;
};

}  // namespace fhe_toolkit::crypto::detail

#endif
