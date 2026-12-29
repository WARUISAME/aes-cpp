#include "AES.h"

#include "detail/Validation.h"
#include "detail/Random.h"
#include "AesBulkWorker.h"
#include "SoftwareFixslice.h"

#include <cstddef>
#include <functional>
#include <limits>

namespace {
template <typename Container>
class EraseOnExit {
public:
    explicit EraseOnExit(Container& buffer) : buffer_(buffer) {}
    ~EraseOnExit() {
        if (active_) {
            volatile uint8_t* bytes = reinterpret_cast<volatile uint8_t*>(buffer_.data());
            size_t size = buffer_.size() * sizeof(typename Container::value_type);
            while (size--) *bytes++ = 0;
        }
    }
    void release() { active_ = false; }
    EraseOnExit(const EraseOnExit&) = delete;
    EraseOnExit& operator=(const EraseOnExit&) = delete;
private:
    Container& buffer_;
    bool active_ = true;
};

uint32_t cpuFeatures() {
#if defined(_MSC_VER)
    int registers[4];
    __cpuid(registers, 1);
    return static_cast<uint32_t>(registers[2]);
#elif defined(__GNUC__)
    unsigned int eax, ebx, ecx, edx;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return ecx;
#endif
    return 0;
}

bool supportsWideAes(uint32_t features) {
#if defined(_M_X64) || defined(__x86_64__)
#if defined(AES_TEST_EMULATE_WIDE)
    constexpr uint32_t required = (1u << 25) | (1u << 9) | (1u << 1); // AES, SSSE3, PCLMUL
    return (features & required) == required;
#else
    constexpr uint32_t required = (1u << 28) | (1u << 27); // AVX, OSXSAVE
    if ((features & required) != required) return false;
    uint32_t ebx = 0, ecx = 0;
    uint64_t xcr0 = 0;
#if defined(_MSC_VER)
    int registers[4];
    __cpuid(registers, 0);
    if (registers[0] < 7) return false;
    __cpuidex(registers, 7, 0);
    ebx = static_cast<uint32_t>(registers[1]);
    ecx = static_cast<uint32_t>(registers[2]);
    xcr0 = _xgetbv(0);
#elif defined(__GNUC__)
    unsigned eax, unused, xcrLow, xcrHigh;
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &unused)) return false;
    __asm__("xgetbv" : "=a"(xcrLow), "=d"(xcrHigh) : "c"(0));
    xcr0 = (static_cast<uint64_t>(xcrHigh) << 32) | xcrLow;
#endif
    constexpr uint32_t vaesAndVpclmul = (1u << 9) | (1u << 10);
    return (xcr0 & 6) == 6 && (ebx & (1u << 5)) != 0 &&
           (ecx & vaesAndVpclmul) == vaesAndVpclmul;
#endif
#else
    (void)features;
    return false;
#endif
}

inline __m128i swapGhashBytes(__m128i block) {
    return _mm_shuffle_epi8(block, _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8,
                                                 7,  6,  5,  4,  3,  2, 1, 0));
}

// Reversing GHASH's polynomial coefficients gives the reciprocal modulus
// x^128 + x^127 + x^126 + x^121 + 1. In that representation a byte swap is
// enough to load a block, and the key needs one factor of x to compensate
// for Montgomery reduction by x^128.
inline __m128i ghashMontgomeryKey(__m128i key) {
    const __m128i reflected = swapGhashBytes(key);
    const __m128i topBit = _mm_srai_epi32(_mm_shuffle_epi32(reflected, 0xff), 31);
    const __m128i modulusLow = _mm_set_epi32(static_cast<int>(0xc2000000u), 0, 0, 1);
    const __m128i carry = _mm_slli_si128(_mm_srli_epi64(reflected, 63), 8);
    const __m128i shifted = _mm_or_si128(_mm_slli_epi64(reflected, 1), carry);
    return _mm_xor_si128(shifted, _mm_and_si128(topBit, modulusLow));
}

struct GhashProduct {
    __m128i low;
    __m128i high;
    __m128i cross;
};

// Win32 has eight XMM registers. Use the wider batches on x64.
constexpr size_t gcmBatchBlocks = sizeof(void*) == 8 ? 8 : 4;
#if defined(AES_CPP_SINGLE_THREADED)
constexpr bool enableBulkThreads = false;
#else
constexpr bool enableBulkThreads = true;
#endif
constexpr size_t parallelRecordThreshold = 256 * 1024;
constexpr size_t parallelSplitAlignment = 128;

inline GhashProduct ghashProduct(__m128i x, __m128i h) {
    const __m128i xHalves = _mm_xor_si128(x, _mm_srli_si128(x, 8));
    const __m128i hHalves = _mm_xor_si128(h, _mm_srli_si128(h, 8));
    return {_mm_clmulepi64_si128(x, h, 0x00), _mm_clmulepi64_si128(x, h, 0x11),
            _mm_clmulepi64_si128(xHalves, hHalves, 0x00)};
}

inline void addGhashProduct(GhashProduct& sum, const GhashProduct& term) {
    sum.low = _mm_xor_si128(sum.low, term.low);
    sum.high = _mm_xor_si128(sum.high, term.high);
    sum.cross = _mm_xor_si128(sum.cross, term.cross);
}

inline __m128i reduceGhashProduct(const GhashProduct& product) {
    const __m128i middle = _mm_xor_si128(product.cross, _mm_xor_si128(product.low, product.high));
    const __m128i productLow = _mm_xor_si128(product.low, _mm_slli_si128(middle, 8));
    const __m128i productHigh = _mm_xor_si128(product.high, _mm_srli_si128(middle, 8));

    // Choose m so the low half of product + m * modulus is zero. The
    // modulus is its own inverse modulo x^128, so m is one truncated fold.
    if (gcmBatchBlocks == 8) {
        // Multiply each 64-bit lane by x^63 + x^62 + x^57. Shifts compute
        // the two halves without occupying the carry-less multiply unit.
        const auto lowHalf = [](__m128i lane) {
            return _mm_xor_si128(_mm_slli_epi64(lane, 63),
                                 _mm_xor_si128(_mm_slli_epi64(lane, 62), _mm_slli_epi64(lane, 57)));
        };
        const auto highHalf = [](__m128i lane) {
            return _mm_xor_si128(_mm_srli_epi64(lane, 1),
                                 _mm_xor_si128(_mm_srli_epi64(lane, 2), _mm_srli_epi64(lane, 7)));
        };
        const __m128i fold = lowHalf(productLow);
        const __m128i m = _mm_xor_si128(productLow, _mm_slli_si128(fold, 8));
        // The lowest term of the lane multiplier is x^57. Applying it
        // twice vanishes modulo x^64, so lowHalf(m) is also fold.
        const __m128i correction = _mm_xor_si128(highHalf(m), _mm_srli_si128(fold, 8));
        return _mm_xor_si128(_mm_xor_si128(productHigh, m), correction);
    }
    const __m128i polynomial = _mm_set_epi32(0, 0, static_cast<int>(0xc2000000u), 0);
    const __m128i foldLow = _mm_clmulepi64_si128(productLow, polynomial, 0x00);
    const __m128i m = _mm_xor_si128(productLow, _mm_slli_si128(foldLow, 8));
    const __m128i foldHigh = _mm_clmulepi64_si128(m, polynomial, 0x01);
    return _mm_xor_si128(_mm_xor_si128(productHigh, m),
                         _mm_xor_si128(_mm_srli_si128(foldLow, 8), foldHigh));
}

inline __m128i multiplyGhashClmul(__m128i x, __m128i h) {
    return reduceGhashProduct(ghashProduct(x, h));
}

using GcmBlock = std::array<uint8_t, 16>;

#if defined(AES_CPP_NASM_X64)
// The NASM kernels use VEX-encoded 128-bit AES and CLMUL instructions.
bool gcmX64Available() {
    static const bool available = [] {
        constexpr uint32_t required = (1u << 28) | (1u << 27) | (1u << 25) | (1u << 9) | (1u << 1);
        if ((cpuFeatures() & required) != required) return false;
#if defined(_MSC_VER)
        return (_xgetbv(0) & 6) == 6;
#elif defined(__GNUC__)
        unsigned low, high;
        __asm__("xgetbv" : "=a"(low), "=d"(high) : "c"(0));
        return (low & 6) == 6;
#else
        return false;
#endif
    }();
    return available;
}

struct GcmX64Job {
    const uint8_t* input;
    uint8_t* output;
    size_t bytes;
    const void* roundKeys;
    const GcmBlock* powers;
    const GcmBlock* halves;
    GcmBlock* accumulator;
    const GcmBlock* counter;
    size_t rounds;
};

static_assert(offsetof(GcmX64Job, input) == 0 && offsetof(GcmX64Job, output) == 8 &&
                  offsetof(GcmX64Job, bytes) == 16 && offsetof(GcmX64Job, roundKeys) == 24 &&
                  offsetof(GcmX64Job, powers) == 32 && offsetof(GcmX64Job, halves) == 40 &&
                  offsetof(GcmX64Job, accumulator) == 48 && offsetof(GcmX64Job, counter) == 56 &&
                  offsetof(GcmX64Job, rounds) == 64,
              "AesGcmX64.asm requires the x64 job layout");

extern "C" void aes_cpp_gcm_ghash32(const GcmX64Job* job);
extern "C" void aes_cpp_gcm_ctr8(const GcmX64Job* job);
extern "C" void aes_cpp_gcm_encrypt6(const GcmX64Job* job);
#endif

template <typename T>
void storeBigEndian(uint8_t* output, T value) {
    for (size_t i = sizeof(T); i > 0; --i) {
        output[i - 1] = static_cast<uint8_t>(value);
        value >>= 8;
    }
}

inline __m128i gcmCounterBlock(__m128i nonce, uint32_t counter) {
#if defined(_MSC_VER)
    const uint32_t reversed = _byteswap_ulong(counter);
#elif defined(__GNUC__)
    const uint32_t reversed = __builtin_bswap32(counter);
#else
    uint32_t reversed;
    storeBigEndian(reinterpret_cast<uint8_t*>(&reversed), counter);
#endif
    return _mm_or_si128(nonce, _mm_slli_si128(_mm_cvtsi32_si128(static_cast<int>(reversed)), 12));
}

inline void xorGcmBlock(const uint8_t* input, __m128i mask, uint8_t* output) {
    const __m128i block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(input));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(output), _mm_xor_si128(block, mask));
}

template <typename Update>
void ghashSegment(const uint8_t* data, size_t size, const Update& update) {
    while (size >= 16) {
        update(data);
        data += 16;
        size -= 16;
    }
    if (size != 0) {
        GcmBlock tail{};
        std::memcpy(tail.data(), data, size);
        update(tail.data());
    }
}

inline __m128i loadGcmBlock(const uint8_t* data) {
    return _mm_loadu_si128(reinterpret_cast<const __m128i*>(data));
}

inline __m128i loadGhashBlock(const uint8_t* data) {
    return swapGhashBytes(loadGcmBlock(data));
}

#if defined(AES_CPP_NASM_X64)
template <size_t Count>
void setupHashHalves(const std::array<GcmBlock, Count>& powers, std::array<GcmBlock, Count / 2>& halves) {
    for (size_t i = 0; i < halves.size(); ++i) {
        const __m128i even = loadGcmBlock(powers[2 * i].data());
        const __m128i odd = loadGcmBlock(powers[2 * i + 1].data());
        const __m128i evenHalves = _mm_xor_si128(even, _mm_srli_si128(even, 8));
        const __m128i oddHalves = _mm_xor_si128(odd, _mm_srli_si128(odd, 8));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(halves[i].data()),
                         _mm_unpacklo_epi64(evenHalves, oddHalves));
    }
}
#endif

template <size_t Count>
void initializeHashPowers(__m128i h, size_t count, std::array<GcmBlock, Count>& powers) {
    _mm_storeu_si128(reinterpret_cast<__m128i*>(powers[0].data()), h);
    for (size_t exponent = 2; exponent <= count; ++exponent) {
        const size_t half = exponent / 2;
        const __m128i left = loadGcmBlock(powers[half - 1].data());
        const __m128i right = loadGcmBlock(powers[exponent - half - 1].data());
        _mm_storeu_si128(reinterpret_cast<__m128i*>(powers[exponent - 1].data()),
                         multiplyGhashClmul(left, right));
    }
}

template <bool Polyval = false>
__m128i hashClmul(const std::array<GcmBlock, 8>& powers, const uint8_t* aad, size_t aadSize,
                  const uint8_t* input, size_t size, const GcmBlock* lengths,
                  const GcmBlock* state = nullptr, const aes_detail::GcmNativeHash* nativeHash = nullptr) {
    const __m128i h = loadGcmBlock(powers[0].data());
    __m128i accumulator = state ? loadGhashBlock(state->data()) : _mm_setzero_si128();
    const auto load = [](const uint8_t* data) {
        return Polyval ? loadGcmBlock(data) : loadGhashBlock(data);
    };
    const auto update = [&](const uint8_t* data) {
        accumulator = multiplyGhashClmul(_mm_xor_si128(accumulator, load(data)), h);
    };

#if defined(AES_CPP_NASM_X64)
    if (!Polyval && nativeHash != nullptr) {
        const auto updateSegment = [&](const uint8_t* data, size_t length) {
            constexpr size_t batchSize = 8 * 16;
            const size_t bulk = length - length % batchSize;
            if (bulk != 0) {
                GcmBlock stateBlock;
                EraseOnExit<GcmBlock> clearState(stateBlock);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(stateBlock.data()), accumulator);
                const GcmX64Job job{data, nullptr, bulk, nullptr, nativeHash->powers.data(), nativeHash->halves.data(),
                                    &stateBlock, nullptr, 0};
                aes_cpp_gcm_ghash32(&job);
                accumulator = loadGcmBlock(stateBlock.data());
                data += bulk;
                length -= bulk;
            }
            ghashSegment(data, length, update);
        };
        updateSegment(aad, aadSize);
        updateSegment(input, size);
        if (lengths) update(lengths->data());
        return swapGhashBytes(accumulator);
    }
#else
    (void)nativeHash;
#endif

    if (gcmBatchBlocks == 8 && (aadSize >= 256 || size >= 256)) {
        const __m128i h2 = loadGcmBlock(powers[1].data());
        const __m128i h3 = loadGcmBlock(powers[2].data());
        const __m128i h4 = loadGcmBlock(powers[3].data());
        const __m128i h5 = loadGcmBlock(powers[4].data());
        const __m128i h6 = loadGcmBlock(powers[5].data());
        const __m128i h7 = loadGcmBlock(powers[6].data());
        const __m128i h8 = loadGcmBlock(powers[7].data());
        const auto updateSegment = [&](const uint8_t* data, size_t length) {
            while (length >= 128) {
                GhashProduct sum = ghashProduct(_mm_xor_si128(accumulator, load(data)), h8);
                addGhashProduct(sum, ghashProduct(load(data + 16), h7));
                addGhashProduct(sum, ghashProduct(load(data + 32), h6));
                addGhashProduct(sum, ghashProduct(load(data + 48), h5));
                addGhashProduct(sum, ghashProduct(load(data + 64), h4));
                addGhashProduct(sum, ghashProduct(load(data + 80), h3));
                addGhashProduct(sum, ghashProduct(load(data + 96), h2));
                addGhashProduct(sum, ghashProduct(load(data + 112), h));
                accumulator = reduceGhashProduct(sum);
                data += 128;
                length -= 128;
            }
            ghashSegment(data, length, update);
        };
        updateSegment(aad, aadSize);
        updateSegment(input, size);
    } else if (aadSize >= 128 || size >= 128) {
        const __m128i h2 = loadGcmBlock(powers[1].data());
        const __m128i h3 = loadGcmBlock(powers[2].data());
        const __m128i h4 = loadGcmBlock(powers[3].data());
        const auto updateSegment = [&](const uint8_t* data, size_t length) {
            // Expand four GHASH steps and reduce the sum of products once.
            while (length >= 64) {
                GhashProduct sum = ghashProduct(_mm_xor_si128(accumulator, load(data)), h4);
                addGhashProduct(sum, ghashProduct(load(data + 16), h3));
                addGhashProduct(sum, ghashProduct(load(data + 32), h2));
                addGhashProduct(sum, ghashProduct(load(data + 48), h));
                accumulator = reduceGhashProduct(sum);
                data += 64;
                length -= 64;
            }
            ghashSegment(data, length, update);
        };
        updateSegment(aad, aadSize);
        updateSegment(input, size);
    } else {
        ghashSegment(aad, aadSize, update);
        ghashSegment(input, size, update);
    }
    if (lengths) update(lengths->data());
    return Polyval ? accumulator : swapGhashBytes(accumulator);
}

#include "WideAes.h"

template <bool Polyval = false>
__m128i dispatchHash(bool wide, const std::array<GcmBlock, 8>& powers, const uint8_t* aad, size_t aadSize,
                     const uint8_t* data, size_t size, const GcmBlock* lengths,
                     const GcmBlock* state = nullptr, const aes_detail::GcmNativeHash* nativeHash = nullptr) {
#if defined(_M_X64) || defined(__x86_64__)
    if (wide && (aadSize >= 256 || size >= 256)) {
        return wideAes::hash<Polyval>(powers, aad, aadSize, data, size, lengths, state);
    }
#else
    (void)wide;
#endif
    return hashClmul<Polyval>(powers, aad, aadSize, data, size, lengths, state, nativeHash);
}

template <bool LittleEndian>
uint64_t loadFieldWord(const uint8_t* bytes) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) {
        value = (value << 8) | bytes[LittleEndian ? 7 - i : i];
    }
    return value;
}

template <typename T>
void storeLittleEndian(uint8_t* output, T value) {
    for (size_t i = 0; i < sizeof(T); ++i) {
        output[i] = static_cast<uint8_t>(value);
        value >>= 8;
    }
}

// Fixed-work GF(2^128) multiplication in the bit order of each mode.
template <bool Polyval>
void multiplyFieldSoftware(GcmBlock& accumulator, const GcmBlock& key) {
    using Words = std::array<uint64_t, 2>;
    Words input = {loadFieldWord<Polyval>(accumulator.data()),
                   loadFieldWord<Polyval>(accumulator.data() + 8)};
    Words factor = {loadFieldWord<Polyval>(key.data()), loadFieldWord<Polyval>(key.data() + 8)};
    Words result{};
    EraseOnExit<Words> clearInput(input), clearFactor(factor), clearResult(result);

    for (size_t word = 0; word < input.size(); ++word) {
        for (unsigned bit = 0; bit < 64; ++bit) {
            const auto shift = Polyval ? bit : 63 - bit;
            const uint64_t mask = 0 - ((input[word] >> shift) & 1u);
            result[0] ^= factor[0] & mask;
            result[1] ^= factor[1] & mask;
            if (Polyval) {
                const uint64_t carry = 0 - (factor[1] >> 63);
                factor[1] = ((factor[1] << 1) | (factor[0] >> 63)) ^ (0xc200000000000000ULL & carry);
                factor[0] = (factor[0] << 1) ^ (carry & 1u);
            } else {
                const uint64_t carry = 0 - (factor[1] & 1u);
                factor[1] = (factor[1] >> 1) | (factor[0] << 63);
                factor[0] = (factor[0] >> 1) ^ (0xe100000000000000ULL & carry);
            }
        }
    }
    for (size_t i = 0; i < result.size(); ++i) {
        if (Polyval) {
            storeLittleEndian(accumulator.data() + 8 * i, result[i]);
        } else {
            storeBigEndian(accumulator.data() + 8 * i, result[i]);
        }
    }
}



// Compare the entire authentication tag before deciding whether it matched.
bool constantTimeTagEqual(const uint8_t* received, const GcmBlock& expected) {
#if defined(_M_X64) || defined(__x86_64__)
    const __m128i match = _mm_cmpeq_epi8(loadGcmBlock(received), loadGcmBlock(expected.data()));
    return _mm_movemask_epi8(match) == 0xffff;
#else
    volatile uint8_t difference = 0;
    for (size_t i = 0; i < expected.size(); ++i) {
        difference |= received[i] ^ expected[i];
    }
    return difference == 0;
#endif
}

bool overlapsInput(const uint8_t* output, size_t written, const uint8_t* input, size_t size) {
    const std::less<const uint8_t*> less;
    return size != 0 && less(output, input + size) && less(input, output + written);
}

bool overlapsInput(const uint8_t* output, size_t written, const std::vector<uint8_t>& input) {
    return overlapsInput(output, written, input.data(), input.size());
}

size_t cbcPaddingSize(const uint8_t* lastBlock) {
    const uint8_t paddingValue = lastBlock[15];
    unsigned int invalid = (paddingValue == 0) | (paddingValue > 16);
    // Inspect the complete suffix without revealing the failing byte.
#if defined(_M_X64) || defined(__x86_64__)
    const __m128i padding = _mm_set1_epi8(static_cast<char>(paddingValue));
    const __m128i distances = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    const __m128i mask = _mm_cmpgt_epi8(padding, distances);
    const __m128i difference = _mm_and_si128(mask, _mm_xor_si128(loadGcmBlock(lastBlock), padding));
    invalid |= _mm_movemask_epi8(_mm_cmpeq_epi8(difference, _mm_setzero_si128())) != 0xffff;
#else
    for (size_t i = 0; i < 16; ++i) {
        const unsigned int mask = 0U - static_cast<unsigned int>(i < paddingValue);
        invalid |= mask & (lastBlock[15 - i] ^ paddingValue);
    }
#endif
    if (invalid != 0) throw std::invalid_argument("Invalid CBC padding");
    return paddingValue;
}

inline __m128i expandKeyHalf(__m128i key, __m128i assist) {
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 8));
    return _mm_xor_si128(key, assist);
}

template <int Rcon>
__m128i nextAesNiRound(__m128i key, __m128i source) {
    const __m128i assist = _mm_aeskeygenassist_si128(source, Rcon);
    return expandKeyHalf(key, _mm_shuffle_epi32(assist, 0xff));
}

template <int Rcon, class RoundKey>
void nextAes256Pair(__m128i& low, __m128i& high, RoundKey* output) {
    low = nextAesNiRound<Rcon>(low, high);
    const __m128i assist = _mm_aeskeygenassist_si128(low, 0);
    high = expandKeyHalf(high, _mm_shuffle_epi32(assist, 0xaa));
    output[0] = low;
    output[1] = high;
}

// The 192-bit key uses the word schedule below; this path reads complete
// 16-byte halves and is shared by AES and the per-nonce GCM-SIV key.
template <class RoundKey>
void expandAesNiKey(const uint8_t* key, size_t keyBytes, RoundKey* rounds) {
    __m128i low = loadGcmBlock(key);
    rounds[0] = low;
    if (keyBytes == 16) {
        rounds[1] = low = nextAesNiRound<0x01>(low, low);
        rounds[2] = low = nextAesNiRound<0x02>(low, low);
        rounds[3] = low = nextAesNiRound<0x04>(low, low);
        rounds[4] = low = nextAesNiRound<0x08>(low, low);
        rounds[5] = low = nextAesNiRound<0x10>(low, low);
        rounds[6] = low = nextAesNiRound<0x20>(low, low);
        rounds[7] = low = nextAesNiRound<0x40>(low, low);
        rounds[8] = low = nextAesNiRound<0x80>(low, low);
        rounds[9] = low = nextAesNiRound<0x1b>(low, low);
        rounds[10] = nextAesNiRound<0x36>(low, low);
        return;
    }

    __m128i high = loadGcmBlock(key + 16);
    rounds[1] = high;
    nextAes256Pair<0x01>(low, high, rounds + 2);
    nextAes256Pair<0x02>(low, high, rounds + 4);
    nextAes256Pair<0x04>(low, high, rounds + 6);
    nextAes256Pair<0x08>(low, high, rounds + 8);
    nextAes256Pair<0x10>(low, high, rounds + 10);
    nextAes256Pair<0x20>(low, high, rounds + 12);
    rounds[14] = nextAesNiRound<0x40>(low, high);
}

void expandKeyWords(const uint8_t* key, size_t keyWords, size_t rounds, uint32_t* words) {
    constexpr uint8_t rcon[] = {0, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
    for (size_t i = 0; i < keyWords; ++i) {
        const uint8_t* word = key + 4 * i;
        words[i] = (static_cast<uint32_t>(word[0]) << 24) | (static_cast<uint32_t>(word[1]) << 16) |
                   (static_cast<uint32_t>(word[2]) << 8) | word[3];
    }
    for (size_t i = keyWords; i < 4 * (rounds + 1); ++i) {
        uint32_t word = words[i - 1];
        const size_t position = i % keyWords;
        if (position == 0) {
            word = aes_detail::substituteWord((word << 8) | (word >> 24)) ^
                   (static_cast<uint32_t>(rcon[i / keyWords]) << 24);
        } else if (keyWords == 8 && position == 4) {
            word = aes_detail::substituteWord(word);
        }
        words[i] = words[i - keyWords] ^ word;
    }
}

void storeRoundKey(const uint32_t* words, GcmBlock& block) {
    for (size_t i = 0; i < 4; ++i) storeBigEndian(block.data() + 4 * i, words[i]);
}

void expandFixslicedKey(const uint8_t* key, size_t keyWords, size_t rounds, uint32_t* expanded) {
    std::array<uint32_t, 60> words;
    EraseOnExit<std::array<uint32_t, 60>> clearWords(words);
    expandKeyWords(key, keyWords, rounds, words.data());
    GcmBlock roundKey;
    EraseOnExit<GcmBlock> clearRoundKey(roundKey);
    for (size_t round = 0; round <= rounds; ++round) {
        storeRoundKey(words.data() + 4 * round, roundKey);
        aes_detail::fixslice::packRoundKey(expanded + 8 * round, roundKey.data(), round, rounds);
    }
}

template <class RoundKey>
__m128i encryptAesNiBlock(__m128i block, const RoundKey* keys, size_t rounds) {
    block = _mm_xor_si128(block, keys[0]);
    for (size_t i = 1; i < rounds; ++i) block = _mm_aesenc_si128(block, keys[i]);
    return _mm_aesenclast_si128(block, keys[rounds]);
}
}

AES::AES(const std::vector<uint8_t>& cipherKey, const bool aesniflag) {
    constexpr uint32_t aesNi = 1u << 25;
    constexpr uint32_t pclmul = 1u << 1;
    constexpr uint32_t ssse3 = 1u << 9;
    if (aesniflag) {
        constexpr uint32_t widePrerequisites = aesNi | pclmul | ssse3;
        static const uint32_t features = cpuFeatures();
        static const bool wide = (features & widePrerequisites) == widePrerequisites && supportsWideAes(features);
        aesniSupported = (features & aesNi) != 0;
        ghashClmulSupported = (features & (pclmul | ssse3)) == (pclmul | ssse3);
        wideAesSupported = wide;
    }

    EraseOnExit<std::vector<uint8_t>> clearKeyOnFailure(key);
    EraseOnExit<std::vector<RoundKey>> clearRoundsOnFailure(rdKey), clearDecRoundsOnFailure(decKey);
    EraseOnExit<std::vector<uint32_t>> clearFixslicedOnFailure(fixslicedKeys);
    // 逆元テーブルの初期化
    initInverse();

    const bool AES128Flag = cipherKey.size() == AES_128;
    const bool AES192Flag = cipherKey.size() == AES_192;
    const bool AES256Flag = cipherKey.size() == AES_256;

    // Figure 4. Key-Block-Round Combination
    if (AES128Flag) { // AES-128
        Nk = 4;
        Nr = 10;
    }
    else if (AES192Flag) { // AES-192
        Nk = 6;
        Nr = 12;
    }
    else if (AES256Flag) { // AES-256
        Nk = 8;
        Nr = 14;
    }
    else {
        throw std::invalid_argument("Invalid key length");
    }

    // Copy secrets only after all member constructors and cleanup guards succeed.
    // Debug STL container-proxy allocations can throw before this body is entered.
    key = cipherKey;

    if (aesniSupported) {
        rdKey.resize(Nr + 1);
        decKey.resize(Nr + 1);
        if (AES192Flag) {
            // Expand from 32-bit words to avoid reading beyond the 24-byte key.
            std::array<uint32_t, 60> words;
            EraseOnExit<std::array<uint32_t, 60>> clearWords(words);
            expandKeyWords(key.data(), Nk, Nr, words.data());
            for (size_t round = 0; round <= Nr; ++round) {
                storeRoundKey(words.data() + 4 * round, rdKey[round].bytes);
            }
        } else {
            expandAesNiKey(key.data(), key.size(), rdKey.data());
        }

        decKey[0] = rdKey[Nr];
        for (size_t round = 1; round < Nr; ++round) {
            decKey[round] = _mm_aesimc_si128(rdKey[Nr - round]);
        }
        decKey[Nr] = rdKey[0];
    } else {
        fixslicedKeys.resize((Nr + 1) * 8);
        expandFixslicedKey(key.data(), Nk, Nr, fixslicedKeys.data());
    }
    if (ghashClmulSupported) {
        const GcmBlock zero{};
        GcmBlock hashKey{};
        EraseOnExit<GcmBlock> clearHashKey(hashKey);
        encryptGcmBlock(zero.data(), hashKey.data());
        initializeHashPowers(ghashMontgomeryKey(loadGcmBlock(hashKey.data())), gcmBatchBlocks, gcmHashPowers);
    }
    clearKeyOnFailure.release();
    clearRoundsOnFailure.release();
    clearDecRoundsOnFailure.release();
    clearFixslicedOnFailure.release();
}

AES::AES(const AES& other) : AES(other.key, other.aesniSupported || other.ghashClmulSupported) {}

AES::~AES() {
    // 鍵や鍵スケジュールなどの機密情報をメモリから安全に消去する
    if (ghashClmulSupported) {
        secureZeroMemory(gcmHashPowers.data(), gcmBatchBlocks * sizeof(gcmHashPowers[0]));
    }
    if (gcmNativeHashReady.load(std::memory_order_acquire)) {
        secureZeroMemory(&gcmNativeHash, sizeof(gcmNativeHash));
    }
    if (!key.empty()) {
        secureZeroMemory(key.data(), key.size() * sizeof(key[0]));
    }
    if (!rdKey.empty()) {
        secureZeroMemory(rdKey.data(), rdKey.size() * sizeof(rdKey[0]));
    }
    if (!decKey.empty()) {
        secureZeroMemory(decKey.data(), decKey.size() * sizeof(decKey[0]));
    }
    if (!fixslicedKeys.empty()) {
        secureZeroMemory(fixslicedKeys.data(), fixslicedKeys.size() * sizeof(fixslicedKeys[0]));
    }
}

// CBCモードで暗号化
std::vector<uint8_t> AES::encrypt_cbc(const std::vector<uint8_t>& plainText) {
    std::vector<uint8_t> result(cbcRecordSize(plainText.size()));
    writeCbcRecord(plainText, result.data());
    return result;
}

size_t AES::encrypt_cbc_into(const std::vector<uint8_t>& plainText, uint8_t* output, size_t outputSize) {
    const size_t size = cbcRecordSize(plainText.size());
    if (output == nullptr || outputSize < size) {
        throw std::invalid_argument("CBC output buffer is too small or null");
    }
    if (overlapsInput(output, size, plainText)) {
        throw std::invalid_argument("CBC output buffer overlaps the plaintext");
    }
    writeCbcRecord(plainText, output);
    return size;
}

size_t AES::cbcRecordSize(size_t plainSize) const {
    const size_t full = plainSize - plainSize % paddingSize;
    const size_t extra = ivSize + paddingSize;
    if (full > (std::numeric_limits<size_t>::max)() - extra) {
        throw std::invalid_argument("CBC plaintext exceeds the platform's buffer size");
    }
    return full + extra;
}

void AES::writeCbcRecord(const std::vector<uint8_t>& plainText, uint8_t* output) {
    const size_t remaining = plainText.size() % paddingSize;
    const size_t fullBytes = plainText.size() - remaining;
    GcmBlock tail;
    EraseOnExit<GcmBlock> clearTail(tail);
    tail.fill(static_cast<uint8_t>(paddingSize - remaining));
    if (remaining != 0) std::memcpy(tail.data(), plainText.data() + fullBytes, remaining);
    aes_detail::randomBytes(output, ivSize);

    if (aesniSupported) {
        __m128i previous = loadGcmBlock(output);
        for (size_t i = 0; i < fullBytes; i += paddingSize) {
            previous = encryptBlock(_mm_xor_si128(loadGcmBlock(plainText.data() + i), previous));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(output + ivSize + i), previous);
        }
        const __m128i finalBlock = encryptBlock(_mm_xor_si128(loadGcmBlock(tail.data()), previous));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(output + ivSize + fullBytes), finalBlock);
        return;
    }

    GcmBlock block;
    EraseOnExit<GcmBlock> clearBlock(block);
    for (size_t i = 0; i <= fullBytes; i += paddingSize) {
        const uint8_t* input = i == fullBytes ? tail.data() : plainText.data() + i;
        for (size_t j = 0; j < paddingSize; ++j) block[j] = input[j] ^ output[i + j];
        auto* destination = output + ivSize + i;
        aes_detail::fixslice::encrypt(block.data(), block.data(), destination, destination,
                                      fixslicedKeys.data(), Nr);
    }
}

std::vector<uint8_t> AES::decrypt_cbc(const std::vector<uint8_t>& cipherText) {
    const size_t size = cbcPayloadSize(cipherText.size());
    std::vector<uint8_t> plain(size);
    EraseOnExit<std::vector<uint8_t>> clearPlain(plain);
    decryptCbcBlocks(cipherText.data() + ivSize, size, plain.data());
    const size_t padding = cbcPaddingSize(plain.data() + size - paddingSize);
    secureZeroMemory(plain.data() + size - padding, padding);
    plain.resize(size - padding);
    clearPlain.release();
    return plain;
}

size_t AES::decrypt_cbc_into(const std::vector<uint8_t>& cipherText, uint8_t* output, size_t outputSize) {
    const size_t size = cbcPayloadSize(cipherText.size());
    const uint8_t* payload = cipherText.data() + ivSize;
    const size_t prefix = size - paddingSize;
    GcmBlock tail;
    EraseOnExit<GcmBlock> clearTail(tail);
    if (aesniSupported) {
        const uint8_t* last = payload + prefix;
        xorGcmBlock(last - paddingSize, decryptBlock(loadGcmBlock(last)), tail.data());
    } else {
        decryptCbcBlocks(payload + prefix, paddingSize, tail.data());
    }
    const size_t finalBytes = paddingSize - cbcPaddingSize(tail.data());
    const size_t plainSize = prefix + finalBytes;
    if (plainSize == 0) return 0;
    if (output == nullptr || outputSize < plainSize) {
        throw std::invalid_argument("CBC output buffer is too small or null");
    }
    if (overlapsInput(output, plainSize, cipherText)) {
        throw std::invalid_argument("CBC output buffer overlaps an input");
    }

    try {
        decryptCbcBlocks(payload, prefix, output);
        if (finalBytes != 0) std::memcpy(output + prefix, tail.data(), finalBytes);
    } catch (...) {
        secureZeroMemory(output, plainSize);
        throw;
    }
    return plainSize;
}

size_t AES::cbcPayloadSize(size_t recordSize) const {
    if (recordSize < ivSize + paddingSize || (recordSize - ivSize) % paddingSize != 0) {
        throw std::invalid_argument("Invalid CBC cipher text length");
    }
    return recordSize - ivSize;
}

void AES::decryptCbcBlocks(const uint8_t* input, size_t size, uint8_t* output) {
    if (size == 0) return;
    if (aesniSupported) {
        if (enableBulkThreads && size >= parallelRecordThreshold) {
            const size_t split = (size / (2 * parallelSplitAlignment)) * parallelSplitAlignment;
            if (aes_detail::aesBulkWorker().tryRun(
                    [&] { decryptCbcAesNiBlocks(input, split, output); },
                    [&] { decryptCbcAesNiBlocks(input + split, size - split, output + split); })) return;
        }
        decryptCbcAesNiBlocks(input, size, output);
        return;
    }
    std::array<GcmBlock, 2> blocks;
    EraseOnExit<std::array<GcmBlock, 2>> clearBlocks(blocks);
    while (size != 0) {
        const uint8_t* second = size > 16 ? input + 16 : input;
        aes_detail::fixslice::decrypt(input, second, blocks[0].data(), blocks[1].data(),
                                       fixslicedKeys.data(), Nr);
        const size_t bytes = std::min(size, size_t(32));
        const uint8_t* previous = input - paddingSize;
        for (size_t i = 0; i < bytes; ++i) output[i] = blocks[i / 16][i % 16] ^ previous[i];
        input += bytes;
        output += bytes;
        size -= bytes;
    }
}

//----------ソフトウェア----------
std::vector<uint8_t> AES::cipher(const std::vector<uint8_t> &inputBytes) {
    if (inputBytes.size() != 16) {
        throw std::invalid_argument("AES block size must be exactly 16 bytes");
    }

    std::vector<uint8_t> result(16);
    encryptGcmBlock(inputBytes.data(), result.data());
    return result;
}


std::vector<uint8_t> AES::invCipher(const std::vector<uint8_t>& inputBytes) {
    if (inputBytes.size() != 16) {
        throw std::invalid_argument("AES block size must be exactly 16 bytes");
    }

    if (aesniSupported) {
        __m128i block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inputBytes.data()));
        __m128i decryptedBlock = decryptBlock(block);
        std::vector<uint8_t> result(16);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(result.data()), decryptedBlock);
        return result;
    }

    std::vector<uint8_t> result(16);
    aes_detail::fixslice::decrypt(inputBytes.data(), inputBytes.data(), result.data(), result.data(),
                                   fixslicedKeys.data(), Nr);
    return result;
}

//----------GCM----------
// GCMモードで暗号化
std::vector<uint8_t> AES::encrypt_gcm(const std::vector<uint8_t>& plainText, const std::vector<uint8_t>& additionalData) {
    aes_detail::validateAeadLengths(plainText.size(), additionalData.size(), false);
    std::vector<uint8_t> result(gcmIvSize + plainText.size() + gcmTagSize);
    aes_detail::randomBytes(result.data(), gcmIvSize);
    writeGcmRecord(plainText, result.data(), additionalData, result.data());
    return result;
}

std::vector<uint8_t> AES::encrypt_gcm_with_nonce(const std::vector<uint8_t>& plainText,
    const std::vector<uint8_t>& iv, const std::vector<uint8_t>& additionalData) {
    aes_detail::validateAeadLengths(plainText.size(), additionalData.size(), false);
    if (iv.size() != gcmIvSize) throw std::invalid_argument("GCM nonce must be 12 bytes");

    std::vector<uint8_t> result(gcmIvSize + plainText.size() + gcmTagSize);
    writeGcmRecord(plainText, iv.data(), additionalData, result.data());
    return result;
}

size_t AES::encrypt_gcm_into(const std::vector<uint8_t>& plainText, uint8_t* output,
                             size_t outputSize, const std::vector<uint8_t>& additionalData) {
    return encryptGcmInto(plainText, nullptr, additionalData, output, outputSize);
}

size_t AES::encrypt_gcm_with_nonce_into(const std::vector<uint8_t>& plainText,
    const std::vector<uint8_t>& nonce, uint8_t* output, size_t outputSize,
    const std::vector<uint8_t>& additionalData) {
    return encryptGcmInto(plainText, &nonce, additionalData, output, outputSize);
}

size_t AES::encryptGcmInto(const std::vector<uint8_t>& plainText, const std::vector<uint8_t>* nonce,
                           const GcmAadInput& aad, uint8_t* output, size_t outputSize) {
    aes_detail::validateAeadLengths(plainText.size(), aad.size, false);
    if (nonce && nonce->size() != gcmIvSize) throw std::invalid_argument("GCM nonce must be 12 bytes");

    const size_t written = gcmIvSize + plainText.size() + gcmTagSize;
    if (output == nullptr || outputSize < written) {
        throw std::invalid_argument("GCM output buffer is too small or null");
    }
    if (overlapsInput(output, written, plainText) ||
        (nonce && overlapsInput(output, written, *nonce)) ||
        (!aad.state && overlapsInput(output, written, aad.data, aad.size))) {
        throw std::invalid_argument("GCM output buffer overlaps an input");
    }
    if (nonce) {
        writeGcmRecord(plainText, nonce->data(), aad, output);
    } else {
        GcmBlock generated;
        aes_detail::randomBytes(generated.data(), gcmIvSize);
        writeGcmRecord(plainText, generated.data(), aad, output);
    }
    return written;
}

void AES::writeGcmRecord(const std::vector<uint8_t>& plainText, const uint8_t* nonce,
                          const GcmAadInput& aad, uint8_t* output) {
    if (nonce != output) std::memcpy(output, nonce, gcmIvSize);
    uint8_t* ciphertext = output + gcmIvSize;
    try {
        if (enableBulkThreads && plainText.size() >= parallelRecordThreshold && aesniSupported && ghashClmulSupported &&
            tryEncryptGcmParallel(plainText.data(), plainText.size(), nonce, aad, ciphertext)) return;

        // Long records with short AAD can overlap CTR and GHASH. For larger
        // AAD, the two-pass path can also batch the AAD's multiplication.
        if (gcmBatchBlocks == 8 && aesniSupported && ghashClmulSupported && !wideAesSupported &&
            plainText.size() >= 384 && (aad.state || aad.size < 128)) {
            encryptGcmStitched(plainText.data(), plainText.size(), nonce, aad, ciphertext);
            return;
        }
        gcmCtr(plainText.data(), plainText.size(), nonce, ciphertext);
        gcmTag(nonce, aad, ciphertext, plainText.size(), ciphertext + plainText.size());
    } catch (...) {
        secureZeroMemory(output, gcmIvSize + plainText.size() + gcmTagSize);
        throw;
    }
}

// GCMモードで復号化
std::vector<uint8_t> AES::decrypt_gcm(const std::vector<uint8_t>& cipherText, const std::vector<uint8_t>& additionalData) {
    const size_t size = gcmPlaintextSize(cipherText.size(), additionalData.size());
    authenticateGcmRecord(cipherText.data(), size, additionalData);
    std::vector<uint8_t> plainText(size);
    decryptGcmPayload(cipherText.data(), size, plainText.data());
    return plainText;
}

size_t AES::decrypt_gcm_into(const std::vector<uint8_t>& cipherText, uint8_t* output,
                            size_t outputSize, const std::vector<uint8_t>& additionalData) {
    return decryptGcmInto(cipherText, additionalData, output, outputSize);
}

size_t AES::decryptGcmInto(const std::vector<uint8_t>& cipherText, const GcmAadInput& aad,
                           uint8_t* output, size_t outputSize) {
    const size_t size = gcmPlaintextSize(cipherText.size(), aad.size);
    if (size > 0) {
        if (output == nullptr || outputSize < size) {
            throw std::invalid_argument("GCM output buffer is too small or null");
        }
        if (overlapsInput(output, size, cipherText) ||
            (!aad.state && overlapsInput(output, size, aad.data, aad.size))) {
            throw std::invalid_argument("GCM output buffer overlaps an input");
        }
    }
    authenticateGcmRecord(cipherText.data(), size, aad);
    decryptGcmPayload(cipherText.data(), size, output);
    return size;
}

size_t AES::gcmPlaintextSize(size_t recordSize, size_t aadSize) const {
    const size_t overhead = gcmIvSize + gcmTagSize;
    if (recordSize < overhead) {
        throw std::invalid_argument("Invalid GCM cipher text length");
    }
    const size_t size = recordSize - overhead;
    aes_detail::validateAeadLengths(size, aadSize, false);
    return size;
}

void AES::authenticateGcmRecord(const uint8_t* record, size_t size, const GcmAadInput& aad) {
    const uint8_t* ciphertext = record + gcmIvSize;
    GcmBlock expectedTag{};
    EraseOnExit<GcmBlock> clearExpectedTag(expectedTag);
    gcmTag(record, aad, ciphertext, size, expectedTag.data());
    if (!constantTimeTagEqual(ciphertext + size, expectedTag)) {
        throw std::runtime_error("GCM authentication failed");
    }
}

void AES::decryptGcmPayload(const uint8_t* record, size_t size, uint8_t* output) {
    try {
        gcmCtr(record + gcmIvSize, size, record, output);
    } catch (...) {
        secureZeroMemory(output, size);
        throw;
    }
}

void AES::encryptGcmBlock(const uint8_t* input, uint8_t* output) {
    if (aesniSupported) {
        const __m128i block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(input));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(output), encryptBlock(block));
    } else {
        aes_detail::fixslice::encrypt(input, input, output, output, fixslicedKeys.data(), Nr);
    }
}


void AES::gcmTag(const uint8_t* nonce, const GcmAadInput& aad,
                 const uint8_t* ciphertext, size_t size, uint8_t* tag) {
    GcmBlock j0{};
    std::memcpy(j0.data(), nonce, gcmIvSize);
    j0.back() = 1;

    GcmBlock lengths;
    storeBigEndian(lengths.data(), static_cast<uint64_t>(aad.size) * 8);
    storeBigEndian(lengths.data() + 8, static_cast<uint64_t>(size) * 8);
    const size_t aadToHash = aad.state ? 0 : aad.size;
    if (aesniSupported && ghashClmulSupported) {
        const __m128i tagMask = encryptBlock(loadGcmBlock(j0.data()));
        const auto* nativeHash = prepareGcmNativeHash(size, aadToHash);
        const __m128i hash = dispatchHash(wideAesSupported, gcmHashPowers, aad.data, aadToHash,
                                          ciphertext, size, &lengths, aad.state, nativeHash);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(tag), _mm_xor_si128(tagMask, hash));
        return;
    }

    GcmBlock tagMask{};
    GcmBlock hash{};
    EraseOnExit<GcmBlock> clearTagMask(tagMask), clearHash(hash);
    encryptGcmBlock(j0.data(), tagMask.data());
    if (ghashClmulSupported) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(hash.data()),
                         hashClmul(gcmHashPowers, aad.data, aadToHash, ciphertext, size, &lengths, aad.state));
    } else {
        const GcmBlock zero{};
        GcmBlock hashKey{};
        EraseOnExit<GcmBlock> clearHashKey(hashKey);
        encryptGcmBlock(zero.data(), hashKey.data());
        const auto update = [&](const uint8_t* data) {
            for (size_t i = 0; i < hash.size(); ++i) {
                hash[i] ^= data[i];
            }
            multiplyFieldSoftware<false>(hash, hashKey);
        };
        if (aad.state) hash = *aad.state;
        ghashSegment(aad.data, aadToHash, update);
        ghashSegment(ciphertext, size, update);
        update(lengths.data());
    }

    for (size_t i = 0; i < hash.size(); ++i) {
        tag[i] = hash[i] ^ tagMask[i];
    }
}

const aes_detail::GcmNativeHash* AES::prepareGcmNativeHash(size_t dataSize, size_t aadSize) const {
#if defined(AES_CPP_NASM_X64)
    if ((dataSize >= 8192 || aadSize >= 4096) && !wideAesSupported && gcmX64Available()) {
        if (!gcmNativeHashReady.load(std::memory_order_acquire)) {
            std::call_once(gcmNativeHashOnce, [this] {
                // Publish read-only tables after the first bulk GCM operation
                // that needs them. The warmed path only loads the ready flag.
                initializeHashPowers(loadGcmBlock(gcmHashPowers[0].data()), gcmNativeHash.powers.size(),
                                     gcmNativeHash.powers);
                setupHashHalves(gcmNativeHash.powers, gcmNativeHash.halves);
                gcmNativeHashReady.store(true, std::memory_order_release);
            });
        }
        return &gcmNativeHash;
    }
#else
    (void)dataSize;
    (void)aadSize;
#endif
    return nullptr;
}

AES::GcmFixedAad::GcmFixedAad(const std::vector<uint8_t>& key, const std::vector<uint8_t>& aad,
                              bool aesniflag)
    : aes_(key, aesniflag), aadSize_(aad.size()) {
    aes_detail::validateAeadLengths(0, aadSize_, false);
    if (aes_.ghashClmulSupported) {
        const __m128i hash = dispatchHash(aes_.wideAesSupported, aes_.gcmHashPowers,
                                          aad.data(), aadSize_, nullptr, 0, nullptr, nullptr,
                                          aes_.prepareGcmNativeHash(0, aadSize_));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(hash_.data()), hash);
    } else {
        const GcmBlock zero{};
        GcmBlock hashKey{};
        EraseOnExit<GcmBlock> clearHashKey(hashKey);
        aes_.encryptGcmBlock(zero.data(), hashKey.data());
        ghashSegment(aad.data(), aadSize_, [&](const uint8_t* block) {
            for (size_t i = 0; i < hash_.size(); ++i) hash_[i] ^= block[i];
            multiplyFieldSoftware<false>(hash_, hashKey);
        });
    }
}

AES::GcmFixedAad::~GcmFixedAad() {
    aes_.secureZeroMemory(hash_.data(), hash_.size());
}

size_t AES::GcmFixedAad::encrypt_into(const std::vector<uint8_t>& plaintext, uint8_t* output,
                                     size_t outputSize) {
    return aes_.encryptGcmInto(plaintext, nullptr, GcmAadInput(aadSize_, hash_), output, outputSize);
}

size_t AES::GcmFixedAad::encrypt_with_nonce_into(const std::vector<uint8_t>& plaintext,
                                                const std::vector<uint8_t>& nonce, uint8_t* output,
                                                size_t outputSize) {
    return aes_.encryptGcmInto(plaintext, &nonce, GcmAadInput(aadSize_, hash_), output, outputSize);
}

size_t AES::GcmFixedAad::decrypt_into(const std::vector<uint8_t>& record, uint8_t* output, size_t outputSize) {
    return aes_.decryptGcmInto(record, GcmAadInput(aadSize_, hash_), output, outputSize);
}

void AES::gcmCtr(const uint8_t* input, size_t size, const uint8_t* nonce, uint8_t* output) {
    if (size == 0) return;
    if (aesniSupported) {
        gcmCtrAesNi(input, size, nonce, output);
        return;
    }

    GcmBlock counterBlock{};
    std::memcpy(counterBlock.data(), nonce, gcmIvSize);
    softwareCtr(input, size, counterBlock, 2, false, output, fixslicedKeys.data(), Nr);
}

void AES::softwareCtr(const uint8_t* input, size_t size, const GcmBlock& initial,
                       uint32_t counter, bool littleEndian, uint8_t* output,
                       const uint32_t* roundKeys, size_t rounds) {
    std::array<GcmBlock, 2> counters = {initial, initial};
    std::array<GcmBlock, 2> masks;
    EraseOnExit<std::array<GcmBlock, 2>> clearMasks(masks);
    const auto setCounter = [&](GcmBlock& block, uint32_t value) {
        if (littleEndian) storeLittleEndian(block.data(), value);
        else storeBigEndian(block.data() + 12, value);
    };

    while (size != 0) {
        setCounter(counters[0], counter);
        setCounter(counters[1], size > 16 ? counter + 1 : counter);
        counter += 2;
        aes_detail::fixslice::encrypt(counters[0].data(), counters[1].data(), masks[0].data(),
                                      masks[1].data(), roundKeys, rounds);
        const size_t bytes = std::min(size, size_t(32));
        for (size_t i = 0; i < bytes; ++i) output[i] = input[i] ^ masks[i / 16][i % 16];
        input += bytes;
        output += bytes;
        size -= bytes;
    }
}


void AES::encryptGcmStitched(const uint8_t* input, size_t size, const uint8_t* nonce,
                            const GcmAadInput& aad, uint8_t* output) const {
    GcmBlock nonceBytes{};
    std::memcpy(nonceBytes.data(), nonce, gcmIvSize);
    const __m128i nonceBlock = loadGcmBlock(nonceBytes.data());
    const __m128i rk0 = rdKey[0], rkLast = rdKey[Nr];
    const __m128i h = loadGcmBlock(gcmHashPowers[0].data());
    const __m128i h2 = loadGcmBlock(gcmHashPowers[1].data());
    const __m128i h3 = loadGcmBlock(gcmHashPowers[2].data());
    const __m128i h4 = loadGcmBlock(gcmHashPowers[3].data());
    const __m128i h5 = loadGcmBlock(gcmHashPowers[4].data());
    const __m128i h6 = loadGcmBlock(gcmHashPowers[5].data());
    __m128i acc = aad.state ? loadGhashBlock(aad.state->data()) : _mm_setzero_si128();
    const auto push = [&](const uint8_t* block) {
        acc = multiplyGhashClmul(_mm_xor_si128(acc, loadGhashBlock(block)), h);
    };
    if (!aad.state) ghashSegment(aad.data, aad.size, push);
    const size_t messageSize = size;
    const uint8_t* ciphertext = output;
    // Keep the counter in the high lane in native byte order between blocks.
    const __m128i counterShuffle = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12);
    const __m128i counterIncrement = _mm_set_epi32(1, 0, 0, 0);
    __m128i nextCounter = _mm_or_si128(nonceBlock, _mm_set_epi32(2, 0, 0, 0));
#if defined(AES_CPP_NASM_X64)
    if (size >= 2048 && gcmX64Available()) {
        const size_t bulk = size - size % 96;
        std::array<GcmBlock, 4> halves;
        EraseOnExit<std::array<GcmBlock, 4>> clearHalves(halves);
        setupHashHalves(gcmHashPowers, halves);
        GcmBlock hashState, counterState;
        EraseOnExit<GcmBlock> clearState(hashState);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(hashState.data()), acc);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(counterState.data()), nextCounter);
        const GcmX64Job job{input, output, bulk, rdKey.data(), gcmHashPowers.data(), halves.data(),
                            &hashState, &counterState, Nr};
        aes_cpp_gcm_encrypt6(&job);
        acc = loadGcmBlock(hashState.data());
        nextCounter = _mm_add_epi32(nextCounter, _mm_set_epi32(static_cast<int>(bulk / 16), 0, 0, 0));
        input += bulk;
        output += bulk;
        size -= bulk;
        ciphertext = output; // The native kernel has already hashed the full batches.
    }
#endif
    while (size >= 96) {
        const auto makeCounterBlock = [&] {
            const __m128i block = _mm_shuffle_epi8(nextCounter, counterShuffle);
            nextCounter = _mm_add_epi32(nextCounter, counterIncrement);
            return _mm_xor_si128(block, rk0);
        };
        __m128i b0 = makeCounterBlock(), b1 = makeCounterBlock(), b2 = makeCounterBlock();
        __m128i b3 = makeCounterBlock(), b4 = makeCounterBlock(), b5 = makeCounterBlock();
        const auto aesRound = [&](size_t round) {
            const __m128i key = rdKey[round];
            b0 = _mm_aesenc_si128(b0, key);
            b1 = _mm_aesenc_si128(b1, key);
            b2 = _mm_aesenc_si128(b2, key);
            b3 = _mm_aesenc_si128(b3, key);
            b4 = _mm_aesenc_si128(b4, key);
            b5 = _mm_aesenc_si128(b5, key);
        };
        size_t round = 1;
        // Hash the previous ciphertext in the gaps between this batch's
        // AES rounds. Only the first batch has no previous ciphertext.
        if (output != ciphertext) {
            const uint8_t* prev = output - 96;
            GhashProduct sum = ghashProduct(_mm_xor_si128(acc, loadGhashBlock(prev)), h6);
            aesRound(1);
            addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 16), h5));
            aesRound(2);
            addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 32), h4));
            aesRound(3);
            addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 48), h3));
            aesRound(4);
            addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 64), h2));
            aesRound(5);
            addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 80), h));
            acc = reduceGhashProduct(sum);
            round = 6;
        }
        for (; round < Nr; ++round) aesRound(round);
        xorGcmBlock(input + 0, _mm_aesenclast_si128(b0, rkLast), output + 0);
        xorGcmBlock(input + 16, _mm_aesenclast_si128(b1, rkLast), output + 16);
        xorGcmBlock(input + 32, _mm_aesenclast_si128(b2, rkLast), output + 32);
        xorGcmBlock(input + 48, _mm_aesenclast_si128(b3, rkLast), output + 48);
        xorGcmBlock(input + 64, _mm_aesenclast_si128(b4, rkLast), output + 64);
        xorGcmBlock(input + 80, _mm_aesenclast_si128(b5, rkLast), output + 80);
        input += 96;
        output += 96;
        size -= 96;
    }
    // The last complete batch has no following AES rounds to overlap.
    if (output != ciphertext) {
        const uint8_t* prev = output - 96;
        GhashProduct sum = ghashProduct(_mm_xor_si128(acc, loadGhashBlock(prev)), h6);
        addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 16), h5));
        addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 32), h4));
        addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 48), h3));
        addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 64), h2));
        addGhashProduct(sum, ghashProduct(loadGhashBlock(prev + 80), h));
        acc = reduceGhashProduct(sum);
    }
    const auto tailCounter = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(nextCounter, 12)));
    gcmCtrAesNiTail(input, size, nonceBlock, tailCounter, output);
    GcmBlock lengths;
    storeBigEndian(lengths.data(), static_cast<uint64_t>(aad.size) * 8);
    storeBigEndian(lengths.data() + 8, static_cast<uint64_t>(messageSize) * 8);
    const size_t tailBlocks = size / 16 + (size % 16 != 0);
    if (messageSize < 4096 && tailBlocks > 1) {
        // Include the length block in the tail's single GHASH reduction.
        GhashProduct sum = ghashProduct(loadGhashBlock(lengths.data()), h);
        size_t power = tailBlocks;
        ghashSegment(output, size, [&](const uint8_t* block) {
            __m128i value = loadGhashBlock(block);
            if (power == tailBlocks) value = _mm_xor_si128(value, acc);
            addGhashProduct(sum, ghashProduct(value, loadGcmBlock(gcmHashPowers[power].data())));
            --power;
        });
        acc = reduceGhashProduct(sum);
    } else {
        ghashSegment(output, size, push);
        push(lengths.data());
    }
    const __m128i tag = _mm_xor_si128(swapGhashBytes(acc), encryptBlock(gcmCounterBlock(nonceBlock, 1)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(output + size), tag);
}

bool AES::tryEncryptGcmParallel(const uint8_t* input, size_t size, const uint8_t* nonce,
                               const GcmAadInput& aad, uint8_t* output) const {
    const size_t split = (size / (2 * parallelSplitAlignment)) * parallelSplitAlignment;
    const size_t suffixSize = size - split;
    const auto* nativeHash = prepareGcmNativeHash(size);
    GcmBlock firstHash, secondHash;
    EraseOnExit<GcmBlock> clearFirst(firstHash), clearSecond(secondHash);
    if (!aes_detail::aesBulkWorker().tryRun(
            [&] {
                gcmCtrAesNi(input, split, nonce, output);
                const __m128i hash = dispatchHash(wideAesSupported, gcmHashPowers, aad.data,
                                                 aad.state ? 0 : aad.size, output, split, nullptr, aad.state, nativeHash);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(firstHash.data()), hash);
            },
            [&] {
                const auto counter = static_cast<uint32_t>(2 + split / 16);
                gcmCtrAesNi(input + split, suffixSize, nonce, output + split, counter);
                const __m128i hash = dispatchHash(wideAesSupported, gcmHashPowers, nullptr, 0,
                                                 output + split, suffixSize, nullptr, nullptr, nativeHash);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(secondHash.data()), hash);
            })) return false;

    // GHASH(A || B) = GHASH(A) * H^blocks(B) XOR GHASH(B). The split
    // is block-aligned, so only the suffix can contribute padding.
    __m128i hash = loadGhashBlock(firstHash.data());
    const __m128i h = loadGcmBlock(gcmHashPowers[0].data());
    __m128i factor = h;
    size_t blocks = suffixSize / 16 + (suffixSize % 16 != 0);
    while (blocks != 0) {
        if (blocks & 1) hash = multiplyGhashClmul(hash, factor);
        blocks >>= 1;
        if (blocks != 0) factor = multiplyGhashClmul(factor, factor);
    }
    hash = _mm_xor_si128(hash, loadGhashBlock(secondHash.data()));

    GcmBlock lengths;
    storeBigEndian(lengths.data(), static_cast<uint64_t>(aad.size) * 8);
    storeBigEndian(lengths.data() + 8, static_cast<uint64_t>(size) * 8);
    hash = multiplyGhashClmul(_mm_xor_si128(hash, loadGhashBlock(lengths.data())), h);

    GcmBlock j0{};
    std::memcpy(j0.data(), nonce, gcmIvSize);
    j0.back() = 1;
    const __m128i tag = _mm_xor_si128(swapGhashBytes(hash), encryptBlock(loadGcmBlock(j0.data())));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(output + size), tag);
    return true;
}

void AES::gcmCtrAesNi(const uint8_t* input, size_t size, const uint8_t* nonce, uint8_t* output,
                       uint32_t counter) const {
    GcmBlock nonceBytes{};
    std::memcpy(nonceBytes.data(), nonce, gcmIvSize);
    const __m128i nonceBlock = loadGcmBlock(nonceBytes.data());

    if (gcmBatchBlocks == 8 && size >= 128) {
        const size_t wideBytes = size - size % 128;
#if defined(_M_X64) || defined(__x86_64__)
        if (wideAesSupported) {
            GcmBlock initial = nonceBytes;
            storeLittleEndian(initial.data() + 12, counter);
            wideAes::ctr(input, wideBytes, initial, rdKey, Nr, false, output);
        } else
#endif
        {
            gcmCtrAesNiWide(input, wideBytes, nonceBlock, output, counter);
        }
        input += wideBytes;
        output += wideBytes;
        size -= wideBytes;
        counter += static_cast<uint32_t>(wideBytes / 16);
    }
    gcmCtrAesNiTail(input, size, nonceBlock, counter, output);
}

void AES::gcmCtrAesNiTail(const uint8_t* input, size_t size, const __m128i& nonceBlock,
                         uint32_t counter, uint8_t* output) const {
    const __m128i firstKey = rdKey[0];
    const __m128i lastKey = rdKey[Nr];
    // Independent counters let the CPU overlap four AES round chains.
    while (size >= 64) {
        __m128i b0 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter), firstKey);
        __m128i b1 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 1), firstKey);
        __m128i b2 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 2), firstKey);
        __m128i b3 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 3), firstKey);
        for (size_t round = 1; round < Nr; ++round) {
            const __m128i roundKey = rdKey[round];
            b0 = _mm_aesenc_si128(b0, roundKey);
            b1 = _mm_aesenc_si128(b1, roundKey);
            b2 = _mm_aesenc_si128(b2, roundKey);
            b3 = _mm_aesenc_si128(b3, roundKey);
        }
        xorGcmBlock(input,      _mm_aesenclast_si128(b0, lastKey), output);
        xorGcmBlock(input + 16, _mm_aesenclast_si128(b1, lastKey), output + 16);
        xorGcmBlock(input + 32, _mm_aesenclast_si128(b2, lastKey), output + 32);
        xorGcmBlock(input + 48, _mm_aesenclast_si128(b3, lastKey), output + 48);
        counter += 4;
        input += 64;
        output += 64;
        size -= 64;
    }
    while (size >= 16) {
        xorGcmBlock(input, encryptBlock(gcmCounterBlock(nonceBlock, counter++)), output);
        input += 16;
        output += 16;
        size -= 16;
    }
    if (size != 0) {
        GcmBlock mask;
        EraseOnExit<GcmBlock> clearMask(mask);
        const __m128i encrypted = encryptBlock(gcmCounterBlock(nonceBlock, counter));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(mask.data()), encrypted);
        for (size_t i = 0; i < size; ++i) {
            output[i] = input[i] ^ mask[i];
        }
    }
}

void AES::gcmCtrAesNiWide(const uint8_t* input, size_t size, __m128i nonceBlock, uint8_t* output,
                           uint32_t counter) const {
#if defined(AES_CPP_NASM_X64)
    if (size >= 1024 && gcmX64Available()) {
        GcmBlock initial;
        const __m128i ctr = _mm_or_si128(nonceBlock, _mm_set_epi32(static_cast<int>(counter), 0, 0, 0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(initial.data()), ctr);
        const GcmX64Job job{input, output, size, rdKey.data(), nullptr, nullptr, nullptr, &initial, Nr};
        aes_cpp_gcm_ctr8(&job);
        return;
    }
#endif
    const __m128i firstKey = rdKey[0];
    const __m128i lastKey = rdKey[Nr];
    while (size >= 128) {
        __m128i b0 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter), firstKey);
        __m128i b1 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 1), firstKey);
        __m128i b2 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 2), firstKey);
        __m128i b3 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 3), firstKey);
        __m128i b4 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 4), firstKey);
        __m128i b5 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 5), firstKey);
        __m128i b6 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 6), firstKey);
        __m128i b7 = _mm_xor_si128(gcmCounterBlock(nonceBlock, counter + 7), firstKey);
        for (size_t round = 1; round < Nr; ++round) {
            const __m128i key = rdKey[round];
            b0 = _mm_aesenc_si128(b0, key);
            b1 = _mm_aesenc_si128(b1, key);
            b2 = _mm_aesenc_si128(b2, key);
            b3 = _mm_aesenc_si128(b3, key);
            b4 = _mm_aesenc_si128(b4, key);
            b5 = _mm_aesenc_si128(b5, key);
            b6 = _mm_aesenc_si128(b6, key);
            b7 = _mm_aesenc_si128(b7, key);
        }
        xorGcmBlock(input + 0, _mm_aesenclast_si128(b0, lastKey), output + 0);
        xorGcmBlock(input + 16, _mm_aesenclast_si128(b1, lastKey), output + 16);
        xorGcmBlock(input + 32, _mm_aesenclast_si128(b2, lastKey), output + 32);
        xorGcmBlock(input + 48, _mm_aesenclast_si128(b3, lastKey), output + 48);
        xorGcmBlock(input + 64, _mm_aesenclast_si128(b4, lastKey), output + 64);
        xorGcmBlock(input + 80, _mm_aesenclast_si128(b5, lastKey), output + 80);
        xorGcmBlock(input + 96, _mm_aesenclast_si128(b6, lastKey), output + 96);
        xorGcmBlock(input + 112, _mm_aesenclast_si128(b7, lastKey), output + 112);
        counter += 8;
        input += 128;
        output += 128;
        size -= 128;
    }
}

//----------GCM-SIV (RFC 8452)----------

struct AES::GcmSivKey {
    GcmSivKey(const AES& parent, const uint8_t* nonce, GcmBlock& authKey) : owner(parent) {
        std::array<uint8_t, 32> key;
        EraseOnExit<std::array<uint8_t, 32>> clearKey(key);
        owner.deriveGcmSivKeys(nonce, authKey, key.data());
        if (owner.aesniSupported) {
            expandAesNiKey(key.data(), owner.key.size(), roundKeys.data());
        } else {
            expandFixslicedKey(key.data(), owner.Nk, owner.Nr, softwareKeys.data());
        }
    }

    ~GcmSivKey() {
        const size_t rounds = owner.Nr + 1;
        if (owner.aesniSupported) {
            secureZeroMemory(roundKeys.data(), rounds * sizeof(roundKeys[0]));
        } else {
            secureZeroMemory(softwareKeys.data(), rounds * 8 * sizeof(softwareKeys[0]));
        }
    }

    GcmSivKey(const GcmSivKey&) = delete;
    GcmSivKey& operator=(const GcmSivKey&) = delete;

    void encrypt(const uint8_t* input, uint8_t* output) const {
        if (owner.aesniSupported) {
            const __m128i block = encryptAesNiBlock(loadGcmBlock(input), roundKeys.data(), owner.Nr);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(output), block);
        } else {
            aes_detail::fixslice::encrypt(input, input, output, output, softwareKeys.data(), owner.Nr);
        }
    }

    void ctr(const uint8_t* tag, const uint8_t* data, size_t size, uint8_t* output) const;

private:
    const AES& owner;
    std::array<RoundKey, 15> roundKeys;
    std::array<uint32_t, 15 * 8> softwareKeys;
};

void AES::deriveGcmSivKeys(const uint8_t* nonce, GcmBlock& authKey, uint8_t* encKey) const {
    const size_t blocks = Nk == 4 ? 4 : 6;
    const auto keyHalf = [&](size_t index) {
        return index < 2 ? authKey.data() + 8 * index : encKey + 8 * (index - 2);
    };
    GcmBlock counter{};
    std::memcpy(counter.data() + 4, nonce, gcmIvSize);
    if (aesniSupported) {
        const __m128i nonceBlock = loadGcmBlock(counter.data());
        __m128i state[6];
        const __m128i firstKey = rdKey[0];
        const __m128i lastKey = rdKey[Nr];
        for (size_t i = 0; i < blocks; ++i) {
            state[i] = _mm_xor_si128(_mm_or_si128(nonceBlock, _mm_cvtsi32_si128(static_cast<int>(i))), firstKey);
        }
        for (size_t round = 1; round < Nr; ++round) {
            const __m128i roundKey = rdKey[round];
            for (size_t i = 0; i < blocks; ++i) state[i] = _mm_aesenc_si128(state[i], roundKey);
        }
        for (size_t i = 0; i < blocks; ++i) {
            _mm_storel_epi64(reinterpret_cast<__m128i*>(keyHalf(i)), _mm_aesenclast_si128(state[i], lastKey));
        }
        secureZeroMemory(state, sizeof(state));
        return;
    }

    GcmBlock secondCounter = counter;
    std::array<GcmBlock, 2> encrypted;
    EraseOnExit<std::array<GcmBlock, 2>> clearEncrypted(encrypted);
    for (size_t i = 0; i < blocks; i += 2) {
        counter[0] = static_cast<uint8_t>(i);
        secondCounter[0] = static_cast<uint8_t>(i + 1);
        aes_detail::fixslice::encrypt(counter.data(), secondCounter.data(), encrypted[0].data(), encrypted[1].data(),
                                      fixslicedKeys.data(), Nr);
        std::memcpy(keyHalf(i), encrypted[0].data(), 8);
        std::memcpy(keyHalf(i + 1), encrypted[1].data(), 8);
    }
}

void AES::gcmSivTag(const uint8_t* nonce, const GcmBlock& authKey, const std::vector<uint8_t>& aad,
                    const std::vector<uint8_t>& plainText, const GcmSivKey& encryptionKey, uint8_t* tag) {
    GcmBlock hash{};
    EraseOnExit<GcmBlock> clearHash(hash);
    GcmBlock lengths;
    storeLittleEndian(lengths.data(), static_cast<uint64_t>(aad.size()) * 8);
    storeLittleEndian(lengths.data() + 8, static_cast<uint64_t>(plainText.size()) * 8);

    if (ghashClmulSupported) {
        // The shared Montgomery reduction already multiplies by x^-128.
        // POLYVAL's little-endian field representation needs no byte swap.
        std::array<GcmBlock, 8> powers;
        EraseOnExit<std::array<GcmBlock, 8>> clearPowers(powers);
        const size_t longest = std::max(aad.size(), plainText.size());
        const size_t count = gcmBatchBlocks == 8 && longest >= 256 ? 8 : (longest >= 128 ? 4 : 1);
        initializeHashPowers(loadGcmBlock(authKey.data()), count, powers);
        const __m128i result = dispatchHash<true>(wideAesSupported, powers, aad.data(), aad.size(),
                                                 plainText.data(), plainText.size(), &lengths);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(hash.data()), result);
    } else {
        // RFC 8452, Section 3: premultiply H by the field element x^-128.
        const GcmBlock inverse = {0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x92};
        GcmBlock dotKey = authKey;
        EraseOnExit<GcmBlock> clearDotKey(dotKey);
        multiplyFieldSoftware<true>(dotKey, inverse);
        const auto update = [&](const uint8_t* block) {
            for (size_t i = 0; i < hash.size(); ++i) hash[i] ^= block[i];
            multiplyFieldSoftware<true>(hash, dotKey);
        };
        ghashSegment(aad.data(), aad.size(), update);
        ghashSegment(plainText.data(), plainText.size(), update);
        update(lengths.data());
    }
    for (size_t i = 0; i < gcmIvSize; ++i) hash[i] ^= nonce[i];
    hash.back() &= 0x7f;
    encryptionKey.encrypt(hash.data(), tag);
}

void AES::GcmSivKey::ctr(const uint8_t* tag, const uint8_t* data, size_t size, uint8_t* output) const {
    if (size == 0) return;
    GcmBlock initial;
    std::memcpy(initial.data(), tag, initial.size());
    initial.back() |= 0x80;

    const size_t rounds = owner.Nr;
    if (owner.aesniSupported) {
        __m128i counter = loadGcmBlock(initial.data());
#if defined(_M_X64) || defined(__x86_64__)
        if (owner.wideAesSupported && size >= 128) {
            const size_t bytes = size - size % 128;
            wideAes::ctr(data, bytes, initial, roundKeys, rounds, true, output);
            counter = _mm_add_epi32(counter, _mm_cvtsi32_si128(static_cast<int>(bytes / 16)));
            data += bytes;
            output += bytes;
            size -= bytes;
        }
#endif
        const __m128i increment = _mm_cvtsi32_si128(1);
        const __m128i firstKey = roundKeys[0];
        const __m128i lastKey = roundKeys[rounds];
        constexpr size_t batchSize = 16 * gcmBatchBlocks;
        while (size >= batchSize) {
            __m128i b0 = _mm_xor_si128(counter, firstKey);
            __m128i b1 = _mm_xor_si128(_mm_add_epi32(counter, increment), firstKey);
            __m128i b2 = _mm_xor_si128(_mm_add_epi32(counter, _mm_cvtsi32_si128(2)), firstKey);
            __m128i b3 = _mm_xor_si128(_mm_add_epi32(counter, _mm_cvtsi32_si128(3)), firstKey);
            __m128i b4, b5, b6, b7;
            if (gcmBatchBlocks == 8) {
                b4 = _mm_xor_si128(_mm_add_epi32(counter, _mm_cvtsi32_si128(4)), firstKey);
                b5 = _mm_xor_si128(_mm_add_epi32(counter, _mm_cvtsi32_si128(5)), firstKey);
                b6 = _mm_xor_si128(_mm_add_epi32(counter, _mm_cvtsi32_si128(6)), firstKey);
                b7 = _mm_xor_si128(_mm_add_epi32(counter, _mm_cvtsi32_si128(7)), firstKey);
            }
            for (size_t round = 1; round < rounds; ++round) {
                const __m128i roundKey = roundKeys[round];
                b0 = _mm_aesenc_si128(b0, roundKey);
                b1 = _mm_aesenc_si128(b1, roundKey);
                b2 = _mm_aesenc_si128(b2, roundKey);
                b3 = _mm_aesenc_si128(b3, roundKey);
                if (gcmBatchBlocks == 8) {
                    b4 = _mm_aesenc_si128(b4, roundKey);
                    b5 = _mm_aesenc_si128(b5, roundKey);
                    b6 = _mm_aesenc_si128(b6, roundKey);
                    b7 = _mm_aesenc_si128(b7, roundKey);
                }
            }
            xorGcmBlock(data, _mm_aesenclast_si128(b0, lastKey), output);
            xorGcmBlock(data + 16, _mm_aesenclast_si128(b1, lastKey), output + 16);
            xorGcmBlock(data + 32, _mm_aesenclast_si128(b2, lastKey), output + 32);
            xorGcmBlock(data + 48, _mm_aesenclast_si128(b3, lastKey), output + 48);
            if (gcmBatchBlocks == 8) {
                xorGcmBlock(data + 64, _mm_aesenclast_si128(b4, lastKey), output + 64);
                xorGcmBlock(data + 80, _mm_aesenclast_si128(b5, lastKey), output + 80);
                xorGcmBlock(data + 96, _mm_aesenclast_si128(b6, lastKey), output + 96);
                xorGcmBlock(data + 112, _mm_aesenclast_si128(b7, lastKey), output + 112);
            }
            counter = _mm_add_epi32(counter, _mm_cvtsi32_si128(static_cast<int>(gcmBatchBlocks)));
            data += batchSize;
            output += batchSize;
            size -= batchSize;
        }
        while (size >= 16) {
            xorGcmBlock(data, encryptAesNiBlock(counter, roundKeys.data(), rounds), output);
            counter = _mm_add_epi32(counter, increment);
            data += 16;
            output += 16;
            size -= 16;
        }
        if (size != 0) {
            GcmBlock mask;
            EraseOnExit<GcmBlock> clearMask(mask);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(mask.data()), encryptAesNiBlock(counter, roundKeys.data(), rounds));
            for (size_t i = 0; i < size; ++i) output[i] = data[i] ^ mask[i];
        }
        return;
    }

    softwareCtr(data, size, initial, static_cast<uint32_t>(loadFieldWord<true>(initial.data())), true,
                output, softwareKeys.data(), rounds);
}


void AES::validateGcmSivKey() const {
    if (Nk == 6) throw std::invalid_argument("AES-192 is not supported for GCM-SIV (RFC 8452)");
}

std::vector<uint8_t> AES::encrypt_gcm_siv(const std::vector<uint8_t>& plainText,
                                           const std::vector<uint8_t>& additionalData) {
    aes_detail::validateAeadLengths(plainText.size(), additionalData.size(), true);
    validateGcmSivKey();
    std::vector<uint8_t> result(gcmIvSize + plainText.size() + gcmTagSize);
    writeGcmSivRecord(plainText, additionalData, result.data());
    return result;
}

size_t AES::encrypt_gcm_siv_into(const std::vector<uint8_t>& plainText, uint8_t* output,
                                size_t outputSize, const std::vector<uint8_t>& additionalData) {
    aes_detail::validateAeadLengths(plainText.size(), additionalData.size(), true);
    validateGcmSivKey();
    const size_t size = gcmIvSize + plainText.size() + gcmTagSize;
    if (output == nullptr || outputSize < size) {
        throw std::invalid_argument("GCM-SIV output buffer is too small or null");
    }
    if (overlapsInput(output, size, plainText) || overlapsInput(output, size, additionalData)) {
        throw std::invalid_argument("GCM-SIV output buffer overlaps an input");
    }
    writeGcmSivRecord(plainText, additionalData, output);
    return size;
}

void AES::writeGcmSivRecord(const std::vector<uint8_t>& plainText, const std::vector<uint8_t>& aad,
                           uint8_t* output) {
    const size_t size = plainText.size();
    // Prepare the nonce and the per-record keys before writing to output.
    GcmBlock nonce;
    aes_detail::randomBytes(nonce.data(), gcmIvSize);
    GcmBlock authKey{};
    EraseOnExit<GcmBlock> clearAuthKey(authKey);
    const GcmSivKey encryptionKey(*this, nonce.data(), authKey);

    std::memcpy(output, nonce.data(), gcmIvSize);
    uint8_t* ciphertext = output + gcmIvSize;
    uint8_t* tag = ciphertext + size;
    try {
        gcmSivTag(nonce.data(), authKey, aad, plainText, encryptionKey, tag);
        encryptionKey.ctr(tag, plainText.data(), size, ciphertext);
    } catch (...) {
        secureZeroMemory(output, gcmIvSize + size + gcmTagSize);
        throw;
    }
}

size_t AES::gcmSivPlaintextSize(size_t recordSize, size_t aadSize) const {
    validateGcmSivKey();
    const size_t overhead = gcmIvSize + gcmTagSize;
    if (recordSize < overhead) throw std::invalid_argument("Invalid GCM-SIV cipher text length");
    const size_t size = recordSize - overhead;
    aes_detail::validateAeadLengths(size, aadSize, true);
    return size;
}

std::vector<uint8_t> AES::decrypt_gcm_siv(const std::vector<uint8_t>& cipherText,
                                           const std::vector<uint8_t>& additionalData) {
    std::vector<uint8_t> plainText(gcmSivPlaintextSize(cipherText.size(), additionalData.size()));
    decryptGcmSivRecord(cipherText.data(), plainText, additionalData);
    return plainText;
}

size_t AES::decrypt_gcm_siv_into(const std::vector<uint8_t>& cipherText, std::vector<uint8_t>& output,
                                std::vector<uint8_t>& scratch, const std::vector<uint8_t>& additionalData) {
    if (&output == &scratch || &output == &cipherText || &scratch == &cipherText ||
        &output == &additionalData || &scratch == &additionalData) {
        throw std::invalid_argument("GCM-SIV buffers must not alias either input or each other");
    }
    const size_t size = gcmSivPlaintextSize(cipherText.size(), additionalData.size());
    if (size > scratch.capacity()) {
        std::vector<uint8_t> replacement(size);
        if (!scratch.empty()) secureZeroMemory(scratch.data(), scratch.size());
        scratch.swap(replacement);
    } else {
        if (size < scratch.size()) secureZeroMemory(scratch.data() + size, scratch.size() - size);
        scratch.resize(size);
    }
    decryptGcmSivRecord(cipherText.data(), scratch, additionalData);
    output.swap(scratch);
    return size;
}

void AES::decryptGcmSivRecord(const uint8_t* nonce, std::vector<uint8_t>& plainText,
                             const std::vector<uint8_t>& aad) {
    EraseOnExit<std::vector<uint8_t>> clearPlaintext(plainText);
    const size_t size = plainText.size();
    const uint8_t* ciphertext = nonce + gcmIvSize;
    const uint8_t* tag = ciphertext + size;
    GcmBlock authKey{};
    EraseOnExit<GcmBlock> clearAuthKey(authKey);
    const GcmSivKey encryptionKey(*this, nonce, authKey);

    encryptionKey.ctr(tag, ciphertext, size, plainText.data());
    GcmBlock expectedTag{};
    EraseOnExit<GcmBlock> clearExpectedTag(expectedTag);
    gcmSivTag(nonce, authKey, aad, plainText, encryptionKey, expectedTag.data());
    if (!constantTimeTagEqual(tag, expectedTag)) {
        throw std::runtime_error("GCM-SIV authentication failed");
    }
    clearPlaintext.release();
}



//----------AES-NI----------

#if defined(AES_CPP_NASM_X64)
extern "C" void aes_cpp_cbc256_decrypt8(const uint8_t* input, size_t size, uint8_t* output,
                                        const void* roundKeys);
#endif

#if defined(_M_X64) || defined(__x86_64__)
namespace {
template <size_t Rounds, class RoundKeys>
void decryptCbcEight(const uint8_t* input, size_t size, uint8_t* output, const RoundKeys& keys) {
    constexpr size_t batchSize = 128;
    const __m128i first = keys[0];
    const __m128i last = keys[Rounds];
    while (size >= batchSize) {
        __m128i b0 = _mm_xor_si128(loadGcmBlock(input), first);
        __m128i b1 = _mm_xor_si128(loadGcmBlock(input + 16), first);
        __m128i b2 = _mm_xor_si128(loadGcmBlock(input + 32), first);
        __m128i b3 = _mm_xor_si128(loadGcmBlock(input + 48), first);
        __m128i b4 = _mm_xor_si128(loadGcmBlock(input + 64), first);
        __m128i b5 = _mm_xor_si128(loadGcmBlock(input + 80), first);
        __m128i b6 = _mm_xor_si128(loadGcmBlock(input + 96), first);
        __m128i b7 = _mm_xor_si128(loadGcmBlock(input + 112), first);
        for (size_t round = 1; round < Rounds; ++round) {
            const __m128i key = keys[round];
            b0 = _mm_aesdec_si128(b0, key);
            b1 = _mm_aesdec_si128(b1, key);
            b2 = _mm_aesdec_si128(b2, key);
            b3 = _mm_aesdec_si128(b3, key);
            b4 = _mm_aesdec_si128(b4, key);
            b5 = _mm_aesdec_si128(b5, key);
            b6 = _mm_aesdec_si128(b6, key);
            b7 = _mm_aesdec_si128(b7, key);
        }
        xorGcmBlock(input - 16, _mm_aesdeclast_si128(b0, last), output);
        xorGcmBlock(input, _mm_aesdeclast_si128(b1, last), output + 16);
        xorGcmBlock(input + 16, _mm_aesdeclast_si128(b2, last), output + 32);
        xorGcmBlock(input + 32, _mm_aesdeclast_si128(b3, last), output + 48);
        xorGcmBlock(input + 48, _mm_aesdeclast_si128(b4, last), output + 64);
        xorGcmBlock(input + 64, _mm_aesdeclast_si128(b5, last), output + 80);
        xorGcmBlock(input + 80, _mm_aesdeclast_si128(b6, last), output + 96);
        xorGcmBlock(input + 96, _mm_aesdeclast_si128(b7, last), output + 112);
        input += batchSize;
        output += batchSize;
        size -= batchSize;
    }
}
}
#endif

void AES::decryptCbcAesNiBlocks(const uint8_t* input, size_t remaining, uint8_t* output) const {
    // The inverse cipher is independent for each block. Only the final XOR
    // depends on the previous ciphertext, which is already available.
#if defined(_M_X64) || defined(__x86_64__)
    constexpr size_t wideBatch = 128;
    if (remaining >= wideBatch) {
        const size_t bytes = remaining - remaining % wideBatch;
        switch (Nr) {
            case 10: decryptCbcEight<10>(input, bytes, output, decKey); break;
            case 12: decryptCbcEight<12>(input, bytes, output, decKey); break;
            case 14:
#if defined(AES_CPP_NASM_X64)
                static_assert(sizeof(RoundKey) == 16, "NASM kernels require contiguous 16-byte round keys");
                aes_cpp_cbc256_decrypt8(input, bytes, output, decKey.data());
#else
                decryptCbcEight<14>(input, bytes, output, decKey);
#endif
                break;
        }
        input += bytes;
        output += bytes;
        remaining -= bytes;
    }
#endif
    constexpr size_t blocks = 4;
    constexpr size_t batchSize = 16 * blocks;
    const __m128i firstKey = decKey[0];
    const __m128i lastKey = decKey[Nr];
    while (remaining >= batchSize) {
        __m128i states[blocks];
        for (size_t i = 0; i < blocks; ++i) {
            states[i] = _mm_xor_si128(loadGcmBlock(input + 16 * i), firstKey);
        }
        for (size_t round = 1; round < Nr; ++round) {
            const __m128i roundKey = decKey[round];
            for (size_t i = 0; i < blocks; ++i) states[i] = _mm_aesdec_si128(states[i], roundKey);
        }
        for (size_t i = 0; i < blocks; ++i) {
            xorGcmBlock(input + 16 * i - 16, _mm_aesdeclast_si128(states[i], lastKey), output + 16 * i);
        }
        input += batchSize;
        output += batchSize;
        remaining -= batchSize;
    }
    while (remaining != 0) {
        xorGcmBlock(input - 16, decryptBlock(loadGcmBlock(input)), output);
        input += 16;
        output += 16;
        remaining -= 16;
    }
}



__m128i AES::encryptBlock(__m128i block) const {
    return encryptAesNiBlock(block, rdKey.data(), Nr);
}

__m128i AES::decryptBlock(__m128i block) const {
    block = _mm_xor_si128(block, decKey[0]);
    for (size_t i = 1; i < Nr; ++i) {
        block = _mm_aesdec_si128(block, decKey[i]);
    }
    return _mm_aesdeclast_si128(block, decKey[Nr]);
}

//----------共通----------

std::vector<uint8_t> AES::generateRandomBytes(size_t length) {
    std::vector<uint8_t> randomBytes(length);
    aes_detail::randomBytes(randomBytes.data(), randomBytes.size());
    return randomBytes;
}

// XOR two vectors
std::vector<uint8_t> AES::word2ByteArray(uint32_t word) {
    std::vector<uint8_t> byteArray;
    byteArray.push_back((word >> 24) & 0xFF); // 最上位バイト
    byteArray.push_back((word >> 16) & 0xFF);
    byteArray.push_back((word >> 8) & 0xFF);
    byteArray.push_back(word & 0xFF);         // 最下位バイト
    return byteArray;
}

// バイト配列からワードへの変換（ビッグエンディアン）
uint32_t AES::byteArray2Word(const std::vector<uint8_t>& byteArray) {
    uint32_t res = 0;
    for (uint8_t byte : byteArray) {
        res = (res << 8) | byte;
    }
    return res;
}

// メモリの内容をゼロクリアする
void AES::secureZeroMemory(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}
