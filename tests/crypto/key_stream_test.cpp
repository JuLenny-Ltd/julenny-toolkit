#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "crypto/context.h"
#include "crypto/eval_keys.h"
#include "crypto/free_memory.h"
#include "crypto/keys.h"
#include "crypto/ciphertext.h"

using namespace fhe_toolkit::crypto;
namespace fs = std::filesystem;

namespace {

std::vector<std::byte> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE(in);
    std::vector<char> chars((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::vector<std::byte> out(chars.size());
    for (std::size_t i = 0; i < chars.size(); ++i) out[i] = static_cast<std::byte>(chars[i]);
    return out;
}

void write_file(const fs::path& p, const std::vector<std::byte>& bytes) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    REQUIRE(out);
}

// A fresh folder under the system temp folder, removed at the end of a test.
struct TempDir {
    fs::path path;
    TempDir() {
        std::random_device rd;
        path = fs::temp_directory_path() / ("julenny-key-stream-" + std::to_string(rd()) + "-" +
                                            std::to_string(rd()));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    fs::path operator/(const std::string& name) const { return path / name; }
};

// A small BFV context with BV key switching, the technique the large-dataset
// context uses, so the BV key layout is covered without its cost.
CryptoContextSpec bfv_bv_spec() {
    CryptoContextSpec s;
    s.id = "test-bfv-bv";
    s.scheme = "BFV";
    s.plaintext_modulus = 65537;
    s.multiplicative_depth = 2;
    s.key_switch_technique = "BV";
    return s;
}

std::vector<CryptoContextSpec> specs_under_test() {
    return {*get_crypto_context_spec("bfv-default-v1"),
            *get_crypto_context_spec("ckks-default-v1"),
            bfv_bv_spec()};
}

}  // namespace

TEST_CASE("Sum keys: file-to-file key setup matches the in-memory path and works",
          "[crypto][multiparty][keystream][sum]") {
    for (const auto& spec : specs_under_test()) {
        DYNAMIC_SECTION(spec.id) {
            Context ctx(spec);
            TempDir dir;
            const bool ckks = spec.scheme == "CKKS";

            auto kpA = ctx.multiparty_keygen();
            auto kpB = ctx.multiparty_keygen(kpA.public_key);
            const auto& joint_pk = kpB.public_key;

            // The ceremony, one key at a time through files.
            const auto lead_path = dir / "sum-lead.bin";
            const auto main_path = dir / "sum-main.bin";
            const auto final_path = dir / "sum-final.bin";
            const auto lead_bytes = ctx.sum_round1_initial_file(kpA.secret_key, lead_path);
            const auto main_bytes =
                ctx.sum_round1_continue_file(kpB.secret_key, lead_path, joint_pk, main_path);
            const auto final_bytes = ctx.sum_combine_files(lead_path, main_path, joint_pk, final_path);
            REQUIRE(lead_bytes == fs::file_size(lead_path));
            REQUIRE(main_bytes == fs::file_size(main_path));
            REQUIRE(final_bytes == fs::file_size(final_path));
            REQUIRE_FALSE(fs::exists(dir / "sum-final.bin.julenny-partial"));

            // The combine is byte-identical to deserializing both shares whole,
            // combining in memory and serializing.
            auto a = SumKeyMap::deserialize(ctx, read_file(lead_path));
            auto b = SumKeyMap::deserialize(ctx, read_file(main_path));
            auto in_memory = ctx.sum_combine(a, b, joint_pk);
            const auto in_memory_bytes = in_memory.serialize();
            REQUIRE(read_file(final_path) == in_memory_bytes);

            // save_file writes what serialize() returns; load_file reads it back.
            const auto saved_path = dir / "sum-saved.bin";
            REQUIRE(in_memory.save_file(saved_path) == in_memory_bytes.size());
            REQUIRE(read_file(saved_path) == in_memory_bytes);
            auto loaded = SumKeyMap::load_file(ctx, final_path);
            REQUIRE_FALSE(loaded.empty());

            // The contributions have the in-memory path's format and size (their
            // bytes differ: each draws fresh randomness). Another pair of
            // parties, so the in-memory lead's key store does not touch A's.
            auto kpC = ctx.multiparty_keygen();
            auto kpD = ctx.multiparty_keygen(kpC.public_key);
            const auto c_bytes = ctx.sum_round1_initial(kpC.secret_key).serialize();
            REQUIRE(c_bytes.size() == lead_bytes);
            const auto c_path = dir / "sum-c.bin";
            write_file(c_path, c_bytes);
            auto c_loaded = SumKeyMap::deserialize(ctx, read_file(c_path));
            const auto d_bytes =
                ctx.sum_round1_continue(kpD.secret_key, c_loaded, kpD.public_key).serialize();
            REQUIRE(d_bytes.size() == main_bytes);

            // The streamed final key works: EvalSum over a known vector.
            ctx.install_sum_keys(loaded);
            PlaintextPacked pt = ckks ? ctx.encode_ckks_packed({1.5, 2.5, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0})
                                      : ctx.encode_packed({10, 20, 30, 40, 50, 60, 70, 80});
            auto ct = ctx.encrypt(joint_pk, pt);
            auto ct_sum = ctx.eval_sum(ct, 8);
            auto pA = ctx.partial_decrypt_lead(kpA.secret_key, ct_sum);
            auto pB = ctx.partial_decrypt_main(kpB.secret_key, ct_sum);
            auto decoded = ctx.combine_partials({&pA, &pB});
            if (ckks) {
                REQUIRE(std::abs(decoded.real_values()[0] - 37.0) < 1e-2);
            } else {
                REQUIRE(decoded.values()[0] == 360);
            }
        }
    }
}

TEST_CASE("Rotation keys: file-to-file key setup matches the in-memory path and works",
          "[crypto][multiparty][keystream][rotation]") {
    for (const auto& spec : specs_under_test()) {
        DYNAMIC_SECTION(spec.id) {
            Context ctx(spec);
            TempDir dir;
            const bool ckks = spec.scheme == "CKKS";
            const std::vector<int32_t> indices = {1, 3, -2, 7, 3};

            auto kpA = ctx.multiparty_keygen();
            auto kpB = ctx.multiparty_keygen(kpA.public_key);
            const auto& joint_pk = kpB.public_key;

            const auto lead_path = dir / "rot-lead.bin";
            const auto main_path = dir / "rot-main.bin";
            const auto final_path = dir / "rot-final.bin";
            const auto lead_bytes = ctx.rotation_round1_initial_file(kpA.secret_key, indices, lead_path);
            const auto main_bytes = ctx.rotation_round1_continue_file(kpB.secret_key, lead_path, indices,
                                                                      joint_pk, main_path);
            ctx.rotation_combine_files(lead_path, main_path, joint_pk, final_path);

            auto a = RotationKeyMap::deserialize(ctx, read_file(lead_path));
            auto b = RotationKeyMap::deserialize(ctx, read_file(main_path));
            REQUIRE(read_file(final_path) == ctx.rotation_combine(a, b, joint_pk).serialize());

            auto kpC = ctx.multiparty_keygen();
            auto kpD = ctx.multiparty_keygen(kpC.public_key);
            const auto c_bytes = ctx.rotation_round1_initial(kpC.secret_key, indices).serialize();
            REQUIRE(c_bytes.size() == lead_bytes);
            const auto c_path = dir / "rot-c.bin";
            write_file(c_path, c_bytes);
            auto c_loaded = RotationKeyMap::deserialize(ctx, read_file(c_path));
            const auto d_bytes = ctx.rotation_round1_continue(kpD.secret_key, c_loaded, indices,
                                                              kpD.public_key).serialize();
            REQUIRE(d_bytes.size() == main_bytes);

            ctx.install_rotation_keys(RotationKeyMap::load_file(ctx, final_path));
            const std::vector<int64_t> ints = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            const std::vector<double> reals(ints.begin(), ints.end());
            auto ct = ctx.encrypt(joint_pk, ckks ? ctx.encode_ckks_packed(reals) : ctx.encode_packed(ints));
            auto ct_rot = ctx.eval_rotate(ct, 3);
            auto pA = ctx.partial_decrypt_lead(kpA.secret_key, ct_rot);
            auto pB = ctx.partial_decrypt_main(kpB.secret_key, ct_rot);
            auto decoded = ctx.combine_partials({&pA, &pB});
            if (ckks) {
                REQUIRE(std::abs(decoded.real_values()[0] - 4.0) < 1e-1);
                REQUIRE(std::abs(decoded.real_values()[1] - 5.0) < 1e-1);
            } else {
                REQUIRE(decoded.values()[0] == 4);
                REQUIRE(decoded.values()[1] == 5);
            }
        }
    }
}

TEST_CASE("Key set combine refuses shares with different keys",
          "[crypto][multiparty][keystream]") {
    Context ctx(*get_crypto_context_spec("ckks-default-v1"));
    TempDir dir;
    auto kpA = ctx.multiparty_keygen();
    auto kpB = ctx.multiparty_keygen(kpA.public_key);
    const auto& joint_pk = kpB.public_key;

    const auto a_path = dir / "a.bin";
    const auto b_path = dir / "b.bin";
    const auto out_path = dir / "out.bin";
    ctx.rotation_round1_initial_file(kpA.secret_key, {1, 2}, a_path);
    ctx.rotation_round1_continue_file(kpB.secret_key, a_path, {1, 2}, joint_pk, b_path);

    SECTION("different indices, same count") {
        const auto c_path = dir / "c.bin";
        ctx.rotation_round1_initial_file(kpA.secret_key, {1, 4}, c_path);
        REQUIRE_THROWS(ctx.rotation_combine_files(c_path, b_path, joint_pk, out_path));
    }
    SECTION("different count") {
        const auto c_path = dir / "c.bin";
        ctx.rotation_round1_initial_file(kpA.secret_key, {1}, c_path);
        REQUIRE_THROWS(ctx.rotation_combine_files(c_path, b_path, joint_pk, out_path));
    }
    SECTION("the peer's share lacks a key the step needs") {
        REQUIRE_THROWS(
            ctx.rotation_round1_continue_file(kpB.secret_key, a_path, {1, 2, 4}, joint_pk, out_path));
    }
    SECTION("not a key set file") {
        const auto junk = dir / "junk.bin";
        write_file(junk, std::vector<std::byte>(64, std::byte{0}));
        REQUIRE_THROWS(ctx.rotation_combine_files(junk, b_path, joint_pk, out_path));
    }
    REQUIRE_FALSE(fs::exists(out_path));
    REQUIRE_FALSE(fs::exists(dir / "out.bin.julenny-partial"));
}

// The finished file is renamed over the output path, which Windows refuses
// while that path is still open for reading. The old in-memory steps read
// their inputs whole first, so an output path naming an input worked.
TEST_CASE("Key set steps can write over one of their own inputs",
          "[crypto][multiparty][keystream]") {
    Context ctx(*get_crypto_context_spec("ckks-default-v1"));
    TempDir dir;
    auto kpA = ctx.multiparty_keygen();
    auto kpB = ctx.multiparty_keygen(kpA.public_key);
    const auto& joint_pk = kpB.public_key;

    const auto a_path = dir / "a.bin";
    const auto b_path = dir / "b.bin";
    ctx.rotation_round1_initial_file(kpA.secret_key, {1, 2}, a_path);
    ctx.rotation_round1_continue_file(kpB.secret_key, a_path, {1, 2}, joint_pk, b_path);

    SECTION("combine, output is the first share") {
        const auto expected_path = dir / "expected.bin";
        ctx.rotation_combine_files(a_path, b_path, joint_pk, expected_path);
        const auto expected = read_file(expected_path);
        const auto bytes = ctx.rotation_combine_files(a_path, b_path, joint_pk, a_path);
        REQUIRE(bytes == expected.size());
        REQUIRE(read_file(a_path) == expected);
        REQUIRE_FALSE(fs::exists(dir / "a.bin.julenny-partial"));
    }
    SECTION("combine, output is the second share") {
        const auto expected_path = dir / "expected.bin";
        ctx.rotation_combine_files(a_path, b_path, joint_pk, expected_path);
        const auto expected = read_file(expected_path);
        ctx.rotation_combine_files(a_path, b_path, joint_pk, b_path);
        REQUIRE(read_file(b_path) == expected);
        REQUIRE_FALSE(fs::exists(dir / "b.bin.julenny-partial"));
    }
    SECTION("continue, output is the peer's share") {
        const auto size = fs::file_size(b_path);
        const auto bytes =
            ctx.rotation_round1_continue_file(kpB.secret_key, a_path, {1, 2}, joint_pk, a_path);
        REQUIRE(bytes == size);
        REQUIRE(fs::file_size(a_path) == size);
        REQUIRE_FALSE(fs::exists(dir / "a.bin.julenny-partial"));
    }
}

// A hard kill leaves a half-written file the step cannot remove. The next
// write in that folder removes the toolkit's own leftovers once they are a
// day old, and nothing else.
TEST_CASE("Key set steps remove stale half-written files and nothing else",
          "[crypto][keystream]") {
    Context ctx(*get_crypto_context_spec("ckks-default-v1"));
    TempDir dir;
    auto kp = ctx.multiparty_keygen();

    const std::vector<std::byte> junk(16, std::byte{1});
    const auto stale = dir / "old.bin.julenny-partial";
    const auto fresh = dir / "running.bin.julenny-partial";
    const auto foreign = dir / "download.partial";
    write_file(stale, junk);
    write_file(fresh, junk);
    write_file(foreign, junk);
    const auto two_days_ago = fs::file_time_type::clock::now() - std::chrono::hours(48);
    fs::last_write_time(stale, two_days_ago);
    fs::last_write_time(foreign, two_days_ago);

    ctx.rotation_round1_initial_file(kp.secret_key, {1}, dir / "out.bin");

    REQUIRE_FALSE(fs::exists(stale));
    REQUIRE(fs::exists(fresh));
    REQUIRE(fs::exists(foreign));
    REQUIRE(fs::exists(dir / "out.bin"));
}

TEST_CASE("Free memory check", "[crypto][memory]") {
#if defined(_WIN32) || defined(__linux__)
    REQUIRE(available_memory_bytes().has_value());
    REQUIRE(*available_memory_bytes() > 0);
    REQUIRE_THROWS_AS(require_free_memory(std::uint64_t{1} << 62), InsufficientMemoryError);
#endif
    REQUIRE_NOTHROW(require_free_memory(1));
    REQUIRE(format_bytes(std::uint64_t{3} << 29) == "1.5 GB");
    REQUIRE(format_bytes(std::uint64_t{300} << 20) == "300 MB");
}
