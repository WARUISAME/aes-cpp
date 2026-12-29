// Included from AES.cpp's private namespace after the scalar field helpers.
// The test build replaces YMM instructions with two independent XMM lanes.
#if defined(_M_X64) || defined(__x86_64__)
namespace wideAes {

#if defined(AES_TEST_EMULATE_WIDE)
#define AES_WIDE_INLINE inline
#define AES_WIDE_ENTRY inline
struct Pair { __m128i low, high; };
inline Pair join(__m128i low, __m128i high) { return {low, high}; }
inline Pair xorPair(Pair a, Pair b) { return {_mm_xor_si128(a.low, b.low), _mm_xor_si128(a.high, b.high)}; }
inline Pair addWords(Pair a, Pair b) { return {_mm_add_epi32(a.low, b.low), _mm_add_epi32(a.high, b.high)}; }
inline Pair shuffle(Pair a, Pair mask) {
    return {_mm_shuffle_epi8(a.low, mask.low), _mm_shuffle_epi8(a.high, mask.high)};
}
inline Pair aesRound(Pair a, Pair key) { return {_mm_aesenc_si128(a.low, key.low), _mm_aesenc_si128(a.high, key.high)}; }
inline Pair aesLast(Pair a, Pair key) { return {_mm_aesenclast_si128(a.low, key.low), _mm_aesenclast_si128(a.high, key.high)}; }
template <int Which>
Pair carryless(Pair a, Pair b) { return {_mm_clmulepi64_si128(a.low, b.low, Which),
                                       _mm_clmulepi64_si128(a.high, b.high, Which)}; }
inline Pair highToLow(Pair a) { return {_mm_srli_si128(a.low, 8), _mm_srli_si128(a.high, 8)}; }
inline __m128i foldLanes(Pair a) { return _mm_xor_si128(a.low, a.high); }
inline Pair loadPair(const uint8_t* p) { return {loadGcmBlock(p), loadGcmBlock(p + 16)}; }
inline void storePair(uint8_t* p, Pair value) {
    _mm_storeu_si128(reinterpret_cast<__m128i*>(p), value.low);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(p + 16), value.high);
}
inline void finish() {}
#else
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4752)
#define AES_WIDE_INLINE __forceinline
#define AES_WIDE_ENTRY __declspec(noinline) inline
#else
#define AES_WIDE_INLINE __attribute__((target("avx2,vaes,vpclmulqdq"))) inline
#define AES_WIDE_ENTRY __attribute__((target("avx2,vaes,vpclmulqdq"), noinline)) inline
#endif

using Pair = __m256i;
AES_WIDE_INLINE Pair join(__m128i low, __m128i high) {
    return _mm256_inserti128_si256(_mm256_castsi128_si256(low), high, 1);
}
AES_WIDE_INLINE Pair xorPair(Pair a, Pair b) { return _mm256_xor_si256(a, b); }
AES_WIDE_INLINE Pair addWords(Pair a, Pair b) { return _mm256_add_epi32(a, b); }
AES_WIDE_INLINE Pair shuffle(Pair a, Pair mask) { return _mm256_shuffle_epi8(a, mask); }
AES_WIDE_INLINE Pair aesRound(Pair a, Pair key) { return _mm256_aesenc_epi128(a, key); }
AES_WIDE_INLINE Pair aesLast(Pair a, Pair key) { return _mm256_aesenclast_epi128(a, key); }
template <int Which>
AES_WIDE_INLINE Pair carryless(Pair a, Pair b) { return _mm256_clmulepi64_epi128(a, b, Which); }
AES_WIDE_INLINE Pair highToLow(Pair a) { return _mm256_srli_si256(a, 8); }
AES_WIDE_INLINE __m128i foldLanes(Pair a) {
    return _mm_xor_si128(_mm256_castsi256_si128(a), _mm256_extracti128_si256(a, 1));
}
AES_WIDE_INLINE Pair loadPair(const uint8_t* p) { return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p)); }
AES_WIDE_INLINE void storePair(uint8_t* p, Pair value) {
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(p), value);
}
AES_WIDE_INLINE void finish() { _mm256_zeroupper(); }
#endif

AES_WIDE_INLINE Pair both(__m128i value) { return join(value, value); }

AES_WIDE_INLINE __m128i increment(int blocks, bool littleEndian) {
    return littleEndian ? _mm_cvtsi32_si128(blocks) : _mm_set_epi32(blocks, 0, 0, 0);
}

template <typename RoundKeys>
AES_WIDE_ENTRY void ctr(const uint8_t* input, size_t size, const GcmBlock& initial,
                       const RoundKeys& keys, size_t rounds, bool littleEndian, uint8_t* output) {
    // All callers pass a multiple of 128 bytes. Counter carries are confined
    // to the low word for GCM-SIV and to the high word for GCM.
    const __m128i base = loadGcmBlock(initial.data());
    Pair counters = join(base, _mm_add_epi32(base, increment(1, littleEndian)));
    const Pair step = both(increment(8, littleEndian));
    const Pair first = both(keys[0]);
    const Pair last = both(keys[rounds]);
    const Pair nonceShuffle = both(_mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12));
    while (size >= 128) {
        Pair blocks[4];
        for (size_t i = 0; i < 4; ++i) {
            const Pair pair = addWords(counters, both(increment(static_cast<int>(i * 2), littleEndian)));
            blocks[i] = xorPair(first, littleEndian ? pair : shuffle(pair, nonceShuffle));
        }
        for (size_t round = 1; round < rounds; ++round) {
            const Pair key = both(keys[round]);
            for (auto& block : blocks) block = aesRound(block, key);
        }
        for (size_t i = 0; i < 4; ++i) {
            const size_t offset = 32 * i;
            storePair(output + offset, xorPair(loadPair(input + offset), aesLast(blocks[i], last)));
        }
        input += 128;
        output += 128;
        size -= 128;
        counters = addWords(counters, step);
    }
    finish();
}

struct Products {
    Pair low;
    Pair high;
    Pair cross;
};

AES_WIDE_INLINE Products product(Pair x, Pair key, Pair keyHalves) {
    return {carryless<0x00>(x, key), carryless<0x11>(x, key),
            carryless<0x00>(xorPair(x, highToLow(x)), keyHalves)};
}

template <bool Polyval>
inline void appendBlock(__m128i& accumulator, __m128i h, const uint8_t* block) {
    const __m128i next = Polyval ? loadGcmBlock(block) : loadGhashBlock(block);
    accumulator = multiplyGhashClmul(_mm_xor_si128(accumulator, next), h);
}

template <bool Polyval>
AES_WIDE_INLINE void hashSegment(const uint8_t* input, size_t length, const Pair* keys,
                                 const Pair* keyHalves, Pair reverse, __m128i h, __m128i& accumulator) {
    while (length >= 128) {
        Pair first = loadPair(input);
        if (!Polyval) first = shuffle(first, reverse);
        first = xorPair(first, join(accumulator, _mm_setzero_si128()));
        auto sum = product(first, keys[0], keyHalves[0]);
        for (size_t i = 1; i < 4; ++i) {
            Pair blocks = loadPair(input + 32 * i);
            if (!Polyval) blocks = shuffle(blocks, reverse);
            const auto term = product(blocks, keys[i], keyHalves[i]);
            sum.low = xorPair(sum.low, term.low);
            sum.high = xorPair(sum.high, term.high);
            sum.cross = xorPair(sum.cross, term.cross);
        }
        const GhashProduct combined = {foldLanes(sum.low), foldLanes(sum.high), foldLanes(sum.cross)};
        accumulator = reduceGhashProduct(combined);
        input += 128;
        length -= 128;
    }
    ghashSegment(input, length, [&](const uint8_t* block) {
        appendBlock<Polyval>(accumulator, h, block);
    });
}

template <bool Polyval>
AES_WIDE_ENTRY __m128i hash(const std::array<GcmBlock, 8>& powers, const uint8_t* aad, size_t aadSize,
                           const uint8_t* data, size_t size, const GcmBlock* lengths, const GcmBlock* state) {
    const __m128i h = loadGcmBlock(powers[0].data());
    const Pair reverse = both(_mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0));
    Pair keys[4], keyHalves[4];
    for (size_t i = 0; i < 4; ++i) {
        keys[i] = join(loadGcmBlock(powers[7 - 2 * i].data()), loadGcmBlock(powers[6 - 2 * i].data()));
        keyHalves[i] = xorPair(keys[i], highToLow(keys[i]));
    }

    __m128i accumulator = state ? loadGhashBlock(state->data()) : _mm_setzero_si128();
    hashSegment<Polyval>(aad, aadSize, keys, keyHalves, reverse, h, accumulator);
    hashSegment<Polyval>(data, size, keys, keyHalves, reverse, h, accumulator);
    if (lengths) appendBlock<Polyval>(accumulator, h, lengths->data());
    finish();
    return Polyval ? accumulator : swapGhashBytes(accumulator);
}

#undef AES_WIDE_INLINE
#undef AES_WIDE_ENTRY
#if defined(_MSC_VER) && !defined(AES_TEST_EMULATE_WIDE)
#pragma warning(pop)
#endif
}
#endif
