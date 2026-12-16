// Sum and rotation key sets, file to file, one key at a time.
//
// A key set is OpenFHE's std::shared_ptr<std::map<uint32_t, EvalKey<DCRTPoly>>>,
// serialized with lbcrypto::Serial (a cereal PortableBinary archive). The
// in-memory path loads whole sets, so a step needs several times the size of
// a set. Here the sets are read and written through cereal archives one map
// entry at a time, in exactly the byte layout cereal uses for the whole map,
// so memory holds a few keys at once and the files do not change.

#include "crypto/context.h"
#include "crypto/eval_keys.h"
#include "crypto/file_io.h"
#include "crypto/free_memory.h"
#include "crypto/keys.h"
#include "internal.h"

#include <algorithm>
#include <cmath>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include <ciphertext-ser.h>
#include <cryptocontext-ser.h>
#include <key/key-ser.h>
#include <scheme/bfvrns/bfvrns-ser.h>
#include <scheme/ckksrns/ckksrns-ser.h>

#include <cereal/archives/portable_binary.hpp>
#include <cereal/types/map.hpp>
#include <cereal/types/memory.hpp>

namespace fhe_toolkit::crypto {

namespace {

namespace fs = std::filesystem;

using KeyMap = std::map<uint32_t, OpenFheEvalKey>;

// Memory the process holds besides the keys of the step: the crypto context
// and its precomputed tables, the secret and public keys, file buffers.
constexpr std::uint64_t kBaseBytes = std::uint64_t{256} << 20;

// Reads a key-set file one key at a time. cereal writes the set as: the
// shared_ptr's id (high bit set: a new object, followed by its data), the
// map's size tag, then each index/key pair (cereal/types/memory.hpp and
// cereal/types/concepts/pair_associative_container.hpp). One archive reads
// the whole file, so its pointer and type tables carry from key to key just
// as when OpenFHE reads the whole map. The archive keeps every key it has
// read; release() empties a key's data once it has been used.
class KeySetReader {
public:
    explicit KeySetReader(const fs::path& path)
        : path_(path), file_(path), archive_(file_.stream()) {
        std::uint32_t id = 0;
        archive_(id);
        if ((id & cereal::detail::msb_32bit) == 0) {
            throw std::runtime_error("not a key set file: " + path_.string());
        }
        cereal::size_type count = 0;
        archive_(cereal::make_size_tag(count));
        if (count == 0) {
            throw std::runtime_error("the key set file holds no keys: " + path_.string());
        }
        count_ = count;
        remaining_ = count;
    }

    std::uint64_t count() const noexcept { return count_; }
    std::uint64_t bytes_per_key() const noexcept { return file_.size() / count_; }

    // Reads the next index and key; false once the set is exhausted.
    bool next(std::uint32_t& index, OpenFheEvalKey& key) {
        if (remaining_ == 0) return false;
        std::uint32_t k = 0;
        OpenFheEvalKey v;
        archive_(cereal::make_map_item(k, v));
        --remaining_;
        // A key whose data is already empty is a second reference to a key
        // read before (and released): not something OpenFHE writes.
        if (!v || v->GetBVector().empty()) {
            throw std::runtime_error("the key set file holds an empty key: " + path_.string());
        }
        if (have_last_ && k <= last_) {
            throw std::runtime_error("the key set file is not in index order: " + path_.string());
        }
        have_last_ = true;
        last_ = k;
        index = k;
        key = std::move(v);
        return true;
    }

private:
    fs::path path_;
    detail::InputFile file_;
    cereal::PortableBinaryInputArchive archive_;
    std::uint64_t count_ = 0;
    std::uint64_t remaining_ = 0;
    bool have_last_ = false;
    std::uint32_t last_ = 0;
};

// Writes a key set one key at a time, in the bytes cereal writes for the
// whole map: the map's shared_ptr id (the archive's first pointer), the size
// tag, then each index/key pair in index order. The count must be known up
// front because the size tag comes first.
class KeySetWriter {
public:
    KeySetWriter(std::ostream& out, std::uint64_t count) : archive_(out), remaining_(count) {
        auto map_pointer = std::make_shared<const KeyMap>();
        const std::uint32_t id = archive_.registerSharedPointer(map_pointer);
        archive_(id);
        cereal::size_type size = count;
        archive_(cereal::make_size_tag(size));
    }

    // Writes one entry. With release, the key's data is freed once written.
    // Every written key stays alive (empty when released): cereal identifies
    // polymorphic objects by address without owning them, so a freed key's
    // address reused by a later key would be written as a back-reference.
    void write(const std::uint32_t& index, const OpenFheEvalKey& key, bool release) {
        if (remaining_ == 0) throw std::logic_error("key set writer: more keys than declared");
        if (have_last_ && index <= last_) throw std::logic_error("key set writer: keys out of order");
        archive_(cereal::make_map_item(index, key));
        --remaining_;
        have_last_ = true;
        last_ = index;
        if (release) key->ClearKeys();
        written_.push_back(key);
    }

    void finish() const {
        if (remaining_ != 0) throw std::logic_error("key set writer: fewer keys than declared");
    }

private:
    cereal::PortableBinaryOutputArchive archive_;
    std::uint64_t remaining_;
    bool have_last_ = false;
    std::uint32_t last_ = 0;
    std::vector<OpenFheEvalKey> written_;
};

void release(OpenFheEvalKey& key) {
    if (key) key->ClearKeys();
    key.reset();
}

// In-memory size of one automorphism key for this context: two vectors of
// polynomials (A and B). HYBRID: one polynomial over Q*P per digit part of Q.
// BV: one polynomial over Q per tower of Q, or per digit of each tower when a
// digit size is set (KeySwitchBV::KeySwitchGenInternal).
std::uint64_t estimated_key_bytes(const OpenFheContext& cc, const OpenFhePrivateKey& sk) {
    const auto params = std::dynamic_pointer_cast<lbcrypto::CryptoParametersRNS>(
        cc->GetCryptoParameters());
    const std::uint64_t n = cc->GetRingDimension();
    if (!params) return 0;
    if (params->GetKeySwitchTechnique() == lbcrypto::HYBRID) {
        const std::uint64_t towers = params->GetParamsQP()->GetParams().size();
        return 2 * std::uint64_t{params->GetNumPartQ()} * n * towers * 8;
    }
    const auto& s = sk->GetPrivateElement();
    const std::uint64_t towers = s.GetNumOfElements();
    const std::uint32_t digit_size = params->GetDigitSize();
    std::uint64_t digits = 0;
    for (std::uint32_t i = 0; i < towers; ++i) {
        if (digit_size == 0) {
            digits += 1;
        } else {
            const double msb = s.GetElementAtIndex(i).GetModulus().GetMSB();
            digits += static_cast<std::uint64_t>(std::ceil(msb / digit_size));
        }
    }
    return 2 * digits * n * towers * 8;
}

std::uint32_t cyclotomic_order(const OpenFheContext& cc) {
    return cc->GetCryptoParameters()->GetElementParams()->GetCyclotomicOrder();
}

// The automorphism indices EvalSumKeyGen makes keys for: mirrors
// AdvancedSHEBase::GenerateIndexListForEvalSum (GenerateIndices2nComplex for
// CKKS, GenerateIndices_2n otherwise), including its 32-bit arithmetic.
std::set<std::uint32_t> sum_initial_indices(const OpenFheContext& cc) {
    const std::uint32_t batch = cc->GetCryptoParameters()->GetEncodingParams()->GetBatchSize();
    const std::uint32_t m = cyclotomic_order(cc);
    if (!lbcrypto::IsPowerOfTwo(m)) {
        throw std::runtime_error("sum keys: only power-of-two cyclotomic orders are supported");
    }
    std::set<std::uint32_t> indices;
    if (lbcrypto::isCKKS(cc->getSchemeId())) {
        const auto count = static_cast<std::size_t>(std::ceil(std::log2(batch)));
        std::uint32_t g = 5;
        for (std::size_t i = 0; i < count; ++i) {
            indices.insert(g);
            g = (g * g) % m;
        }
    } else if (batch > 1) {
        const auto count = static_cast<std::size_t>(std::ceil(std::log2(batch)) - 1);
        std::uint32_t g = 5;
        for (std::size_t i = 0; i < count; ++i) {
            indices.insert(g);
            g = (g * g) % m;
        }
        indices.insert(2 * batch < m ? g : m - 1);
    }
    return indices;
}

// The automorphism indices MultiEvalSumKeyGen makes keys for: mirrors
// MultipartyBase::MultiEvalSumKeyGen, including its 32-bit arithmetic.
std::set<std::uint32_t> sum_continue_indices(const OpenFheContext& cc) {
    const std::uint32_t batch = cc->GetCryptoParameters()->GetEncodingParams()->GetBatchSize();
    const std::uint32_t m = cyclotomic_order(cc);
    std::set<std::uint32_t> indices;
    if (batch > 1) {
        const int count = static_cast<int>(std::ceil(std::log2(batch))) - 1;
        std::uint32_t g = 5;
        for (int i = 0; i < count; ++i) {
            indices.insert(g);
            g = (g * g) % m;
        }
        indices.insert(2 * batch < m ? g : m - 1);
    }
    return indices;
}

// Rotation amounts to automorphism indices, as MultiEvalAtIndexKeyGen and
// EvalAtIndexKeyGen map them.
std::set<std::uint32_t> rotation_indices(const OpenFheContext& cc,
                                         const std::vector<int32_t>& rotations) {
    const std::uint32_t m = cyclotomic_order(cc);
    const bool ckks = lbcrypto::isCKKS(cc->getSchemeId());
    std::set<std::uint32_t> indices;
    for (const int32_t r : rotations) {
        indices.insert(ckks ? lbcrypto::FindAutomorphismIndex2nComplex(r, m)
                            : lbcrypto::FindAutomorphismIndex2n(r, m));
    }
    return indices;
}

// First party's contribution: one automorphism key per index, generated and
// written one at a time. SchemeBase::EvalAutomorphismKeyGen is what
// EvalSumKeyGen and EvalAtIndexKeyGen call for the whole list; called per
// index it does not touch the context's key store.
std::uint64_t initial_file(const OpenFheContext& cc, const OpenFhePrivateKey& sk,
                           const std::set<std::uint32_t>& indices, const fs::path& out) {
    if (indices.empty()) throw std::runtime_error("this context needs no keys of this kind");
    require_free_memory(kBaseBytes + 2 * estimated_key_bytes(cc, sk));

    detail::OutputFile file(out);
    {
        KeySetWriter writer(file.stream(), indices.size());
        const auto scheme = cc->GetScheme();
        for (const std::uint32_t index : indices) {
            auto made = scheme->EvalAutomorphismKeyGen(sk, {index});
            auto it = made->find(index);
            if (it != made->end() && it->second) {
                writer.write(index, it->second, true);
                continue;
            }
            // OpenFHE makes no key for an index this secret key already has in
            // the context's key store (a process that made keys before); the
            // in-memory path returns that stored key, so write it, and leave
            // it intact in the store.
            const auto& stored =
                lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::GetEvalAutomorphismKeyMap(
                    sk->GetKeyTag());
            auto s = stored.find(index);
            if (s == stored.end() || !s->second) {
                throw std::runtime_error("no key was generated for automorphism index " +
                                         std::to_string(index));
            }
            writer.write(index, s->second, false);
        }
        writer.finish();
    }
    return file.commit();
}

// Second party's contribution: for each index, the peer's key for that index
// is extended with this party's secret (MultiEvalAutomorphismKeyGen, which
// MultiEvalSumKeyGen and MultiEvalAtIndexKeyGen call for the whole list) and
// written before the next is read. Keys in the peer's set that are not
// needed are skipped, as OpenFHE skips them; a needed key that is missing is
// an error, as in OpenFHE.
std::uint64_t continue_file(const OpenFheContext& cc, const OpenFhePrivateKey& sk,
                            const fs::path& prev, const std::set<std::uint32_t>& indices,
                            const std::string& key_tag, const fs::path& out) {
    if (indices.empty()) throw std::runtime_error("this context needs no keys of this kind");
    // Optional so it can be closed before commit(): Windows will not rename
    // the finished file over an input that is still open, as when the output
    // path names the input.
    std::optional<KeySetReader> reader(std::in_place, prev);
    require_free_memory(kBaseBytes + 3 * reader->bytes_per_key());

    detail::OutputFile file(out);
    {
        KeySetWriter writer(file.stream(), indices.size());
        std::uint32_t index = 0;
        OpenFheEvalKey prev_key;
        std::size_t written = 0;
        while (reader->next(index, prev_key)) {
            if (!indices.contains(index)) {
                release(prev_key);
                continue;
            }
            auto single = std::make_shared<KeyMap>();
            single->emplace(index, prev_key);
            auto made = cc->MultiEvalAutomorphismKeyGen(sk, single, {index}, key_tag);
            single.reset();
            release(prev_key);
            auto it = made->find(index);
            if (it == made->end() || !it->second) {
                throw std::runtime_error("no key was generated for automorphism index " +
                                         std::to_string(index));
            }
            writer.write(index, it->second, true);
            ++written;
        }
        if (written != indices.size()) {
            throw std::runtime_error(
                "the peer's key share lacks keys this step needs: it does not belong to this "
                "key setup");
        }
        writer.finish();
    }
    reader.reset();
    return file.commit();
}

// Final combine: the two shares are walked side by side and each pair of
// keys is added (MultiAddEvalKeys, which MultiAddEvalSumKeys and
// MultiAddEvalAutomorphismKeys call per index) and written before the next
// pair is read. The shares must hold the same indices.
std::uint64_t combine_files(const OpenFheContext& cc, const fs::path& a, const fs::path& b,
                            const std::string& key_tag, const fs::path& out) {
    // Optional for the same reason as in continue_file: closed before commit().
    std::optional<KeySetReader> reader_a(std::in_place, a);
    std::optional<KeySetReader> reader_b(std::in_place, b);
    const auto mismatch = [] {
        return std::runtime_error(
            "the two key shares hold different keys: both must come from the same key setup");
    };
    if (reader_a->count() != reader_b->count()) throw mismatch();
    require_free_memory(kBaseBytes +
                        3 * std::max(reader_a->bytes_per_key(), reader_b->bytes_per_key()));

    detail::OutputFile file(out);
    {
        KeySetWriter writer(file.stream(), reader_a->count());
        std::uint32_t index_a = 0;
        std::uint32_t index_b = 0;
        OpenFheEvalKey key_a;
        OpenFheEvalKey key_b;
        while (reader_a->next(index_a, key_a)) {
            if (!reader_b->next(index_b, key_b) || index_a != index_b) throw mismatch();
            auto sum = cc->MultiAddEvalKeys(key_a, key_b, key_tag);
            release(key_a);
            release(key_b);
            writer.write(index_a, sum, true);
        }
        writer.finish();
    }
    reader_a.reset();
    reader_b.reset();
    return file.commit();
}

}  // namespace

std::uint64_t Context::sum_round1_initial_file(const SecretKey& sk, const fs::path& out) const {
    if (sk.empty()) throw std::runtime_error("sum_round1_initial_file: empty sk");
    return initial_file(impl_->cc, sk.impl_->key, sum_initial_indices(impl_->cc), out);
}

std::uint64_t Context::sum_round1_continue_file(const SecretKey& sk, const fs::path& prev,
                                                const PublicKey& joint_pk,
                                                const fs::path& out) const {
    if (sk.empty() || joint_pk.empty()) {
        throw std::runtime_error("sum_round1_continue_file: empty input");
    }
    return continue_file(impl_->cc, sk.impl_->key, prev, sum_continue_indices(impl_->cc),
                         joint_pk.impl_->key->GetKeyTag(), out);
}

std::uint64_t Context::sum_combine_files(const fs::path& a, const fs::path& b,
                                         const PublicKey& joint_pk, const fs::path& out) const {
    if (joint_pk.empty()) throw std::runtime_error("sum_combine_files: empty joint_pk");
    return combine_files(impl_->cc, a, b, joint_pk.impl_->key->GetKeyTag(), out);
}

std::uint64_t Context::rotation_round1_initial_file(const SecretKey& sk,
                                                    const std::vector<int32_t>& indices,
                                                    const fs::path& out) const {
    if (sk.empty()) throw std::runtime_error("rotation_round1_initial_file: empty sk");
    if (indices.empty()) throw std::runtime_error("rotation_round1_initial_file: indices empty");
    return initial_file(impl_->cc, sk.impl_->key, rotation_indices(impl_->cc, indices), out);
}

std::uint64_t Context::rotation_round1_continue_file(const SecretKey& sk, const fs::path& prev,
                                                     const std::vector<int32_t>& indices,
                                                     const PublicKey& joint_pk,
                                                     const fs::path& out) const {
    if (sk.empty() || joint_pk.empty()) {
        throw std::runtime_error("rotation_round1_continue_file: empty input");
    }
    if (indices.empty()) throw std::runtime_error("rotation_round1_continue_file: indices empty");
    return continue_file(impl_->cc, sk.impl_->key, prev, rotation_indices(impl_->cc, indices),
                         joint_pk.impl_->key->GetKeyTag(), out);
}

std::uint64_t Context::rotation_combine_files(const fs::path& a, const fs::path& b,
                                              const PublicKey& joint_pk,
                                              const fs::path& out) const {
    if (joint_pk.empty()) throw std::runtime_error("rotation_combine_files: empty joint_pk");
    return combine_files(impl_->cc, a, b, joint_pk.impl_->key->GetKeyTag(), out);
}

}  // namespace fhe_toolkit::crypto
