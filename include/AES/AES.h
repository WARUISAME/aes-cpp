#pragma once
#include <vector>
#include <cstdint>
#include <algorithm> // rotate
#include "State.h"
#include "Sbox.h"
#include "GFCPoly.h"
#include "GFPoly.h"

#include <stdexcept>
#include <random>
#include <cstring>
#include <array>
#include <atomic>
#include <mutex>

// AES-NI
#include <immintrin.h>
#include <wmmintrin.h>

// AES-NIがサポートされているかどうかを確認するためのヘッダー
#if defined(_MSC_VER)
    #include <intrin.h>
#elif defined(__GNUC__)
    #include <cpuid.h>
#endif

// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf

namespace aes_detail {
struct GcmNativeHash {
    static constexpr size_t powerCount = sizeof(void*) == 8 ? 32 : 0;
    std::array<std::array<uint8_t, 16>, powerCount> powers;
    std::array<std::array<uint8_t, 16>, powerCount / 2> halves;
};
}

class AES {
public:
    class GcmFixedAad;
    // Pass false to use the software AES and GHASH paths.
    AES(const std::vector<uint8_t>& cipherKey, const bool aesniflag = true);
    AES(const AES& other);

    ~AES();

    // 暗号化ブロック
    std::vector<uint8_t> cipher(const std::vector<uint8_t>& inputBytes);

    // 復号化ブロック
    std::vector<uint8_t> invCipher(const std::vector<uint8_t>& inputBytes);

    // Encrypt using CBC mode
    // CBC has no authentication; use GCM/GCM-SIV for untrusted messages.
    std::vector<uint8_t> encrypt_cbc(const std::vector<uint8_t>& plainText);

    // Write IV || PKCS#7-padded ciphertext into a disjoint caller buffer.
    size_t encrypt_cbc_into(const std::vector<uint8_t>& plainText, uint8_t* output, size_t outputSize);

    // Decrypt using CBC mode
    std::vector<uint8_t> decrypt_cbc(const std::vector<uint8_t>& cipherText);

    // Validate PKCS#7 padding before writing. Return the plaintext length.
    // The output must have room for that length and must not overlap cipherText.
    // Extra bytes are untouched. A null output is allowed for empty plaintext.
    size_t decrypt_cbc_into(const std::vector<uint8_t>& cipherText, uint8_t* output, size_t outputSize);

    // Encrypt using GCM mode
    std::vector<uint8_t> encrypt_gcm(const std::vector<uint8_t>& plainText,
                                      const std::vector<uint8_t>& additionalData = {});

    // Returns nonce || ciphertext || tag, like encrypt_gcm.
    // The caller MUST use a unique 12-byte nonce for every message under a key.
    std::vector<uint8_t> encrypt_gcm_with_nonce(const std::vector<uint8_t>& plainText,
                                      const std::vector<uint8_t>& nonce,
                                      const std::vector<uint8_t>& additionalData = {});

    // Write nonce || ciphertext || tag into a writable buffer of at least
    // plainText.size() + 28 bytes and return the number of bytes written.
    // The written range must not overlap any input. Extra bytes are untouched.
    size_t encrypt_gcm_into(const std::vector<uint8_t>& plainText, uint8_t* output,
                            size_t outputSize, const std::vector<uint8_t>& additionalData = {});

    // Same buffer contract as encrypt_gcm_into. Use a unique 12-byte nonce
    // for every message under a key.
    size_t encrypt_gcm_with_nonce_into(const std::vector<uint8_t>& plainText,
                                     const std::vector<uint8_t>& nonce, uint8_t* output,
                                     size_t outputSize, const std::vector<uint8_t>& additionalData = {});

    // Decrypt using GCM mode
    std::vector<uint8_t> decrypt_gcm(const std::vector<uint8_t>& cipherText,
                                      const std::vector<uint8_t>& additionalData = {});

    // Authenticate nonce || ciphertext || tag before writing plaintext.
    // The output range must not overlap either input. Extra bytes are untouched.
    // Returns the plaintext size. A null output is allowed for empty plaintext.
    size_t decrypt_gcm_into(const std::vector<uint8_t>& cipherText, uint8_t* output,
                            size_t outputSize, const std::vector<uint8_t>& additionalData = {});

    // Encrypt using GCM-SIV mode (RFC 8452)
    // AES-128 and AES-256 only (AES-192 is not defined for GCM-SIV)
    std::vector<uint8_t> encrypt_gcm_siv(const std::vector<uint8_t>& plainText,
                                          const std::vector<uint8_t>& additionalData = {});

    // Same output format and buffer requirements as encrypt_gcm_into.
    size_t encrypt_gcm_siv_into(const std::vector<uint8_t>& plainText, uint8_t* output,
                                size_t outputSize, const std::vector<uint8_t>& additionalData = {});

    // Decrypt using GCM-SIV mode (RFC 8452)
    std::vector<uint8_t> decrypt_gcm_siv(const std::vector<uint8_t>& cipherText,
                                          const std::vector<uint8_t>& additionalData = {});

    // Decrypt into scratch, then swap it with output on successful authentication.
    // Output and scratch must differ from each other and from both inputs.
    // Scratch receives the previous output.
    size_t decrypt_gcm_siv_into(const std::vector<uint8_t>& cipherText, std::vector<uint8_t>& output,
                                std::vector<uint8_t>& scratch, const std::vector<uint8_t>& additionalData = {});

private:
    struct GcmAadInput {
        const uint8_t* data;
        size_t size;
        const std::array<uint8_t, 16>* state;

        GcmAadInput(const std::vector<uint8_t>& aad) : data(aad.data()), size(aad.size()), state(nullptr) {}
        GcmAadInput(size_t aadSize, const std::array<uint8_t, 16>& hash)
            : data(nullptr), size(aadSize), state(&hash) {}
    };

    // --- GCM実装の関数 ---
    
    void gcmCtr(const uint8_t* input, size_t size, const uint8_t* nonce, uint8_t* output);
    static void softwareCtr(const uint8_t* input, size_t size, const std::array<uint8_t, 16>& initial,
                            uint32_t counter, bool littleEndian, uint8_t* output,
                            const uint32_t* roundKeys, size_t rounds);
    void gcmCtrAesNi(const uint8_t* input, size_t size, const uint8_t* nonce, uint8_t* output,
                     uint32_t counter = 2) const;
    void gcmCtrAesNiWide(const uint8_t* input, size_t size, __m128i nonceBlock, uint8_t* output,
                         uint32_t counter) const;
    void gcmCtrAesNiTail(const uint8_t* input, size_t size, const __m128i& nonce,
                         uint32_t counter, uint8_t* output) const;
    void encryptGcmStitched(const uint8_t* input, size_t size, const uint8_t* nonce,
                            const GcmAadInput& aad, uint8_t* output) const;
    const aes_detail::GcmNativeHash* prepareGcmNativeHash(size_t dataSize, size_t aadSize = 0) const;
    bool tryEncryptGcmParallel(const uint8_t* input, size_t size, const uint8_t* nonce,
                              const GcmAadInput& aad, uint8_t* output) const;
    void encryptGcmBlock(const uint8_t* input, uint8_t* output);
    void writeGcmRecord(const std::vector<uint8_t>& plainText, const uint8_t* nonce,
                        const GcmAadInput& aad, uint8_t* output);
    size_t encryptGcmInto(const std::vector<uint8_t>& plainText, const std::vector<uint8_t>* nonce,
                          const GcmAadInput& aad, uint8_t* output, size_t outputSize);
    size_t decryptGcmInto(const std::vector<uint8_t>& record, const GcmAadInput& aad,
                          uint8_t* output, size_t outputSize);
    size_t gcmPlaintextSize(size_t recordSize, size_t aadSize) const;
    void authenticateGcmRecord(const uint8_t* record, size_t size, const GcmAadInput& aad);
    void decryptGcmPayload(const uint8_t* record, size_t size, uint8_t* output);
    void gcmTag(const uint8_t* nonce, const GcmAadInput& aad,
                const uint8_t* ciphertext, size_t size, uint8_t* tag);

    // --- GCM-SIV実装の関数 (RFC 8452) ---
    struct GcmSivKey;
    void deriveGcmSivKeys(const uint8_t* nonce, std::array<uint8_t, 16>& authKey,
                          uint8_t* encKey) const;
    void gcmSivTag(const uint8_t* nonce, const std::array<uint8_t, 16>& authKey,
                   const std::vector<uint8_t>& aad, const std::vector<uint8_t>& plainText,
                   const GcmSivKey& encryptionKey, uint8_t* tag);
    void writeGcmSivRecord(const std::vector<uint8_t>& plainText, const std::vector<uint8_t>& aad, uint8_t* output);
    void decryptGcmSivRecord(const uint8_t* record, std::vector<uint8_t>& plainText, const std::vector<uint8_t>& aad);
    size_t gcmSivPlaintextSize(size_t recordSize, size_t aadSize) const;
    void validateGcmSivKey() const;
    
    // --- AES-NI実装の関数 ---
    
    // AES-NIを使用してCBCモードで暗号化
    void writeCbcRecord(const std::vector<uint8_t>& plainText, uint8_t* output);
    // AES-NIを使用してCBCモードで復号化
    void decryptCbcAesNiBlocks(const uint8_t* input, size_t size, uint8_t* output) const;
    void decryptCbcBlocks(const uint8_t* input, size_t size, uint8_t* output);
    size_t cbcPayloadSize(size_t recordSize) const;
    size_t cbcRecordSize(size_t plainSize) const;

    // AES-NIを使用してブロックを暗号化
    __m128i encryptBlock(__m128i block) const;
    // AES-NIを使用してブロックを復号化
    __m128i decryptBlock(__m128i block) const;

    // --- 共通の関数 ---
    
    // Generate a vector of random bytes of a given size.
    static std::vector<uint8_t> generateRandomBytes(size_t length);



    // 32bitのワードを4バイトの配列に変換
    std::vector<uint8_t> word2ByteArray(uint32_t word);

    // 4バイトの配列を32bitのワードに変換
    uint32_t byteArray2Word(const std::vector<uint8_t>& byteArray);

    // メモリをゼロクリアする
    static void secureZeroMemory(void* ptr, size_t len);

private:
    // AES-NIがサポートされているか true: サポートされている false: サポートされていない
    bool aesniSupported = false;
    bool ghashClmulSupported = false;
    bool wideAesSupported = false;

    const uint8_t AES_128 = 16;
    const uint8_t AES_192 = 24;
    const uint8_t AES_256 = 32;

    std::vector<uint8_t> key; // 暗号キー

    uint8_t Nk = 0;       // キー長 (ワード単位)
    uint8_t Nr = 0;       // ラウンド数

    const uint8_t ivSize = 16;      // IVのサイズ (AESは16バイトのブロックサイズを持つ)
    const uint8_t paddingSize = 16; // パディングサイズ (PKCS7パディング)

    // Byte-backed slots avoid over-aligned allocations on pre-C++17 Win32.
    struct RoundKey {
        std::array<uint8_t, 16> bytes{};
        RoundKey& operator=(__m128i value) {
            _mm_storeu_si128(reinterpret_cast<__m128i*>(bytes.data()), value);
            return *this;
        }
        operator __m128i() const {
            return _mm_loadu_si128(reinterpret_cast<const __m128i*>(bytes.data()));
        }
    };
    std::vector<RoundKey> rdKey;
    std::vector<RoundKey> decKey;

    // Powers H through H^8 in the accelerated GHASH representation.
    std::array<std::array<uint8_t, 16>, 8> gcmHashPowers{};
    mutable aes_detail::GcmNativeHash gcmNativeHash;
    mutable std::once_flag gcmNativeHashOnce;
    mutable std::atomic<bool> gcmNativeHashReady{false};

    // GCM用の定数
    const uint8_t gcmIvSize = 12;    // GCMでは96ビット（12バイト）のIVを推奨
    const uint8_t gcmTagSize = 16;   // 認証タグのサイズ（128ビット）

    std::vector<uint32_t> fixslicedKeys;
};

// An AES-GCM key and a reusable GHASH state for the same complete AAD.
// Each encryption still requires a fresh nonce under this key.
class AES::GcmFixedAad {
public:
    GcmFixedAad(const std::vector<uint8_t>& key, const std::vector<uint8_t>& aad,
                bool aesniflag = true);
    ~GcmFixedAad();

    size_t encrypt_into(const std::vector<uint8_t>& plaintext, uint8_t* output, size_t outputSize);
    size_t encrypt_with_nonce_into(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& nonce,
                                   uint8_t* output, size_t outputSize);
    size_t decrypt_into(const std::vector<uint8_t>& record, uint8_t* output, size_t outputSize);

private:
    AES aes_;
    const size_t aadSize_;
    std::array<uint8_t, 16> hash_{};
};
