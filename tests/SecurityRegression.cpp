#include "AES.h"
#include "detail/Validation.h"
#include <future>
#include <iostream>
#include <limits>
#include <memory>
#include <sstream>

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
template <typename F>
void rejects(F operation) {
    try { operation(); }
    catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("Malformed input was not rejected as invalid_argument");
}
template <typename F>
void authenticationFails(F operation) {
    try { operation(); }
    catch (const std::runtime_error&) { return; }
    throw std::runtime_error("Unauthenticated input returned plaintext");
}
struct Capture {
    std::ostringstream output, error;
    std::streambuf* out = std::cout.rdbuf(output.rdbuf());
    std::streambuf* err = std::cerr.rdbuf(error.rdbuf());
    ~Capture() { std::cout.rdbuf(out); std::cerr.rdbuf(err); }
};

void checkCbc(AES& aes) {
    // Include IV-only input and %4-valid partial blocks that used to overflow SIMD buffers.
    for (size_t length = 0; length <= 81; ++length) {
        if (length >= 32 && (length - 16) % 16 == 0) continue;
        rejects([&] { aes.decrypt_cbc(std::vector<uint8_t>(length, 0)); });
    }
    for (size_t length : {size_t(0), size_t(1), size_t(15), size_t(16), size_t(17), size_t(32),
                          size_t(64), size_t(127), size_t(128), size_t(129), size_t(255), size_t(256), size_t(257)}) {
        const std::vector<uint8_t> plain(length, 0x41);
        auto encrypted = aes.encrypt_cbc(plain);
        std::vector<uint8_t> reusable(encrypted.size() + 3, 0x5a);
        rejects([&] { aes.encrypt_cbc_into(plain, reusable.data(), encrypted.size() - 1); });
        const auto written = aes.encrypt_cbc_into(plain, reusable.data(), reusable.size());
        require(written == encrypted.size(), "CBC encryption returned an incorrect length");
        require(std::all_of(reusable.begin() + written, reusable.end(), [](uint8_t byte) { return byte == 0x5a; }),
                "CBC encryption overwrote trailing bytes");
        reusable.resize(written);
        require(aes.decrypt_cbc(reusable) == plain, "CBC buffer encryption differs");
        require(encrypted.size() >= 32, "Empty plaintext must produce IV plus PKCS#7 block");
        require(aes.decrypt_cbc(encrypted) == plain, "CBC roundtrip changed");
        std::vector<uint8_t> output(length + 3, 0x5a);
        require(aes.decrypt_cbc_into(encrypted, output.data(), output.size()) == length,
                "CBC output length differs");
        require(std::equal(plain.begin(), plain.end(), output.begin()), "CBC output bytes differ");
        require(std::all_of(output.begin() + length, output.end(), [](uint8_t byte) { return byte == 0x5a; }),
                "CBC decryption overwrote trailing bytes");
        if (length == 0) {
            require(aes.decrypt_cbc_into(encrypted, nullptr, 0) == 0, "CBC empty output requires a buffer");
        } else {
            const auto original = encrypted;
            rejects([&] { aes.decrypt_cbc_into(encrypted, output.data(), length - 1); });
            rejects([&] { aes.decrypt_cbc_into(encrypted, nullptr, length); });
            rejects([&] { aes.decrypt_cbc_into(encrypted, encrypted.data() + 16, length); });
            require(encrypted == original, "CBC decryption modified overlapping input");
        }
    }
    // Use raw encryption with zero IV so decrypted padding is precisely controlled.
    for (unsigned int pad = 1; pad <= 16; ++pad) {
        std::vector<uint8_t> block(16, 0x41);
        std::fill(block.end() - pad, block.end(), static_cast<uint8_t>(pad));
        auto payload = aes.cipher(block);
        std::vector<uint8_t> serialized(16, 0);
        serialized.insert(serialized.end(), payload.begin(), payload.end());
        require(aes.decrypt_cbc(serialized) == std::vector<uint8_t>(16 - pad, 0x41), "Valid PKCS#7 padding rejected");
        if (pad > 1) {
            serialized[16 - pad] ^= 1; // IV changes one suffix byte but leaves last byte intact.
            rejects([&] { aes.decrypt_cbc(serialized); });
        }
    }
    for (uint8_t badPad : {uint8_t(0), uint8_t(17), uint8_t(255)}) {
        std::vector<uint8_t> block(16, badPad);
        auto payload = aes.cipher(block);
        std::vector<uint8_t> serialized(16, 0);
        serialized.insert(serialized.end(), payload.begin(), payload.end());
        rejects([&] { aes.decrypt_cbc(serialized); });
        std::vector<uint8_t> output(16, 0x5a);
        rejects([&] { aes.decrypt_cbc_into(serialized, output.data(), output.size()); });
        require(output == std::vector<uint8_t>(16, 0x5a), "CBC padding failure modified the buffer");
    }
}

void checkAead(AES& aes, bool supportsSiv) {
    const std::vector<uint8_t> plain(19, 0x41), aad = {1, 2, 3};
    for (size_t length = 0; length < 28; ++length) {
        rejects([&] { aes.decrypt_gcm(std::vector<uint8_t>(length, 0), aad); });
        if (supportsSiv) rejects([&] { aes.decrypt_gcm_siv(std::vector<uint8_t>(length, 0), aad); });
    }
    for (bool siv : {false, true}) {
        if (siv && !supportsSiv) continue;
        auto encrypted = siv ? aes.encrypt_gcm_siv(plain, aad) : aes.encrypt_gcm(plain, aad);
        auto decrypt = [&](const std::vector<uint8_t>& ct, const std::vector<uint8_t>& ad) {
            return siv ? aes.decrypt_gcm_siv(ct, ad) : aes.decrypt_gcm(ct, ad);
        };
        require(decrypt(encrypted, aad) == plain, "AEAD roundtrip changed");
        authenticationFails([&] { decrypt(encrypted, {9, 2, 3}); });
        for (size_t position : {size_t(0), size_t(12), encrypted.size() - 1}) {
            auto tampered = encrypted;
            tampered[position] ^= 1;
            authenticationFails([&] { decrypt(tampered, aad); });
        }
    }
    if (supportsSiv) {
        const std::vector<uint8_t> message(257, 0x42);
        const size_t size = message.size() + 28;
        std::vector<uint8_t> record(size + 3, 0x5a);
        rejects([&] { aes.encrypt_gcm_siv_into(message, record.data(), size - 1, aad); });
        require(aes.encrypt_gcm_siv_into(message, record.data(), record.size(), aad) == size,
                "GCM-SIV buffer encryption returned an incorrect length");
        require(record.back() == 0x5a, "GCM-SIV buffer encryption overwrote trailing bytes");
        record.resize(size);
        std::vector<uint8_t> output(16, 0x45), scratch(message.size(), 0x46);
        const auto previous = output;
        rejects([&] { aes.decrypt_gcm_siv_into(record, output, output, aad); });
        record.back() ^= 1;
        authenticationFails([&] { aes.decrypt_gcm_siv_into(record, output, scratch, aad); });
        require(output == previous, "GCM-SIV published unauthenticated plaintext");
        require(scratch == std::vector<uint8_t>(message.size()), "GCM-SIV did not clear its scratch plaintext");
        record.back() ^= 1;
        require(aes.decrypt_gcm_siv_into(record, output, scratch, aad) == message.size() &&
                output == message && scratch == previous, "GCM-SIV did not swap the authenticated buffer");
    }
}

// Exercise sparse, dense and reduction-boundary inputs through both public AEAD
// paths. Published vectors also keep two mutually wrong backends from agreeing.
void checkAuthenticationArithmetic(bool useAesNi) {
    AES zeroKey(std::vector<uint8_t>(16, 0), useAesNi);
    const std::vector<uint8_t> nonce(12, 0), plain(16, 0);
    const std::vector<uint8_t> ciphertextAndTag = {
        0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78,
        0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf
    };
    auto expected = nonce;
    expected.insert(expected.end(), ciphertextAndTag.begin(), ciphertextAndTag.end());
    require(zeroKey.encrypt_gcm_with_nonce(plain, nonce) == expected, "NIST GCM encryption changed");
    require(zeroKey.decrypt_gcm(expected) == plain, "NIST GCM decryption changed");

    for (size_t keySize : {size_t(16), size_t(24), size_t(32)}) {
        for (uint8_t pattern : {uint8_t(0), uint8_t(1), uint8_t(0x80), uint8_t(0xff)}) {
            AES sender(std::vector<uint8_t>(keySize, pattern), useAesNi);
            AES receiver(std::vector<uint8_t>(keySize, pattern), !useAesNi);
            for (size_t length : {size_t(0), size_t(1), size_t(15), size_t(16), size_t(17),
                                  size_t(32), size_t(33), size_t(63), size_t(64), size_t(65),
                                  size_t(127), size_t(128), size_t(129), size_t(191), size_t(192), size_t(193),
                                  size_t(255), size_t(256), size_t(257), size_t(383), size_t(384), size_t(385),
                                  size_t(1023), size_t(1024), size_t(1025), size_t(1056),
                                  size_t(2047), size_t(2048), size_t(2049), size_t(8192), size_t(8193),
                                  size_t(16383), size_t(16384), size_t(16385)}) {
                const std::vector<uint8_t> message(length, pattern);
                size_t aadSize = length >= 383 ? 17 : (length == 0 ? 65 : length + 1);
                if (length == 384) aadSize = 127;
                if (length == 385) aadSize = 128;
                const std::vector<uint8_t> aad(aadSize, static_cast<uint8_t>(pattern ^ 0x81));
                // Both backends encrypt identical test inputs for the comparison.
                std::vector<uint8_t> iv(12, pattern);
                iv[0] = static_cast<uint8_t>(length);
                iv[1] = static_cast<uint8_t>(length >> 8);
                iv[2] = 1;
                auto encrypted = sender.encrypt_gcm_with_nonce(message, iv, aad);
                require(receiver.encrypt_gcm_with_nonce(message, iv, aad) == encrypted,
                        "GCM ciphertext or tag differs between backends");
                require(receiver.decrypt_gcm(encrypted, aad) == message, "GCM arithmetic/backend mismatch");
                auto badAad = aad;
                badAad.push_back(pattern);
                authenticationFails([&] { receiver.decrypt_gcm(encrypted, badAad); });
                encrypted.back() ^= 0x80;
                authenticationFails([&] { receiver.decrypt_gcm(encrypted, aad); });
                if (length >= 2048) {
                    const std::vector<uint8_t> sentinel(length, 0x5a);
                    auto output = sentinel;
                    authenticationFails([&] { receiver.decrypt_gcm_into(encrypted, output.data(), output.size(), aad); });
                    require(output == sentinel, "Large GCM record changed output before authentication");
                }
                if (keySize == 24) continue;
                encrypted = sender.encrypt_gcm_siv(message, aad);
                require(receiver.decrypt_gcm_siv(encrypted, aad) == message, "POLYVAL arithmetic/backend mismatch");
                authenticationFails([&] { receiver.decrypt_gcm_siv(encrypted, badAad); });
                encrypted.back() ^= 1;
                authenticationFails([&] { receiver.decrypt_gcm_siv(encrypted, aad); });
            }
        }
    }
}

void checkGcmOutputBuffer(AES& aes) {
    const std::vector<uint8_t> aad = {1, 2, 3};
    const std::vector<uint8_t> plain(129, 0x41);
    std::vector<uint8_t> nonce(12, 0);
    const size_t required = plain.size() + 28;
    std::vector<uint8_t> output(required + 8, 0x5a);

    const auto untouched = output;
    rejects([&] { aes.encrypt_gcm_with_nonce_into(plain, nonce, output.data(), required - 1, aad); });
    rejects([&] { aes.encrypt_gcm_with_nonce_into(plain, nonce, nullptr, required, aad); });
    rejects([&] { aes.encrypt_gcm_with_nonce_into(plain, {}, output.data(), output.size(), aad); });
    require(output == untouched, "GCM buffer validation wrote output");
    rejects([&] { aes.encrypt_gcm_with_nonce_into(plain, nonce, output.data(), output.size(), output); });
    require(output == untouched, "GCM buffer validation modified aliased AAD");

    const auto expected = aes.encrypt_gcm_with_nonce(plain, nonce, aad);
    const auto written = aes.encrypt_gcm_with_nonce_into(plain, nonce, output.data(), output.size(), aad);
    require(written == required, "GCM buffer returned an incorrect length");
    require(std::equal(expected.begin(), expected.end(), output.begin()), "GCM buffer output differs");
    AES copy(aes);
    require(copy.decrypt_gcm(expected, aad) == plain, "Copied AES instance lost its GCM key");
    require(std::all_of(output.begin() + written, output.end(), [](uint8_t byte) { return byte == 0x5a; }),
            "GCM buffer overwrote trailing bytes");

    const auto beforeEmpty = output;
    const auto emptyWritten = aes.encrypt_gcm_into({}, output.data(), output.size(), aad);
    require(emptyWritten == 28, "GCM buffer returned an incorrect empty record length");
    require(aes.decrypt_gcm(std::vector<uint8_t>(output.begin(), output.begin() + emptyWritten), aad).empty(),
            "GCM buffer empty record did not decrypt");
    require(std::equal(output.begin() + emptyWritten, output.end(), beforeEmpty.begin() + emptyWritten),
            "GCM buffer overwrote trailing bytes on reuse");

    std::vector<uint8_t> recovered(plain.size() + 8, 0x5a);
    const auto recoveredBefore = recovered;
    rejects([&] { aes.decrypt_gcm_into(expected, recovered.data(), plain.size() - 1, aad); });
    rejects([&] { aes.decrypt_gcm_into(expected, nullptr, recovered.size(), aad); });
    rejects([&] { aes.decrypt_gcm_into({1, 2, 3}, recovered.data(), recovered.size(), aad); });
    auto overlapping = expected;
    rejects([&] { aes.decrypt_gcm_into(overlapping, overlapping.data() + 12, plain.size(), aad); });
    require(overlapping == expected, "GCM decryption modified overlapping input");

    for (size_t position : {size_t(0), size_t(12), expected.size() - 1}) {
        auto tampered = expected;
        tampered[position] ^= 1;
        authenticationFails([&] { aes.decrypt_gcm_into(tampered, recovered.data(), recovered.size(), aad); });
    }
    authenticationFails([&] { aes.decrypt_gcm_into(expected, recovered.data(), recovered.size(), {4, 5}); });
    require(recovered == recoveredBefore, "GCM decryption wrote before authenticating");

    require(aes.decrypt_gcm_into(expected, recovered.data(), recovered.size(), aad) == plain.size(),
            "GCM decryption returned an incorrect size");
    require(std::equal(plain.begin(), plain.end(), recovered.begin()), "GCM buffer decryption differs");
    require(std::equal(recovered.begin() + plain.size(), recovered.end(), recoveredBefore.begin() + plain.size()),
            "GCM decryption overwrote trailing bytes");

    auto emptyRecord = std::vector<uint8_t>(output.begin(), output.begin() + emptyWritten);
    require(aes.decrypt_gcm_into(emptyRecord, nullptr, 0, aad) == 0, "GCM empty record rejected a null output");
    emptyRecord.back() ^= 1;
    authenticationFails([&] { aes.decrypt_gcm_into(emptyRecord, nullptr, 0, aad); });
}

void checkFixedGcmAad() {
    const std::vector<uint8_t> key(16, 0x62);
    AES reference(key, false);
    unsigned caseNumber = 0;
    for (bool accelerated : {false, true}) {
        AES normal(key, accelerated);
        for (size_t aadSize : {size_t(0), size_t(17), size_t(2049), size_t(4095), size_t(4096), size_t(4097)}) {
            const std::vector<uint8_t> aad(aadSize, 0x43);
            AES::GcmFixedAad fixed(key, aad, accelerated);
            for (size_t size : {size_t(0), size_t(17), size_t(1025)}) {
                std::vector<uint8_t> nonce(12, 0);
                nonce[0] = static_cast<uint8_t>(++caseNumber);
                const std::vector<uint8_t> plain(size, 0x41);
                std::vector<uint8_t> record(size + 28);
                require(fixed.encrypt_with_nonce_into(plain, nonce, record.data(), record.size()) == record.size(),
                        "Fixed GCM AAD returned an incorrect record size");
                const auto expected = reference.encrypt_gcm_with_nonce(plain, nonce, aad);
                require(record == expected && normal.encrypt_gcm_with_nonce(plain, nonce, aad) == expected,
                        "GCM AAD changed ciphertext or tag");
                std::vector<uint8_t> output(size, 0x5a);
                const auto before = output;
                record.back() ^= 1;
                authenticationFails([&] { fixed.decrypt_into(record, output.data(), output.size()); });
                require(output == before, "Fixed GCM AAD exposed unauthenticated output");
                record.back() ^= 1;
                require(fixed.decrypt_into(record, output.data(), output.size()) == size && output == plain,
                        "Fixed GCM AAD did not round-trip");
            }
        }
    }
}

void checkLargeRecords() {
    const std::vector<uint8_t> key(32, 0x35), aad(2051, 0x17), nonce(12, 0x8e);
    constexpr size_t splitThreshold = 256 * 1024;
    AES accelerated(key), software(key, false);
    AES::GcmFixedAad fixed(key, aad);
    for (size_t size : {splitThreshold - 1, splitThreshold, splitThreshold + 259}) {
        std::vector<uint8_t> plaintext(size);
        for (size_t i = 0; i < size; ++i) plaintext[i] = static_cast<uint8_t>(i ^ (i >> 9));
        auto iv = nonce;
        iv.back() = static_cast<uint8_t>(size);
        const auto expected = software.encrypt_gcm_with_nonce(plaintext, iv, aad);
        require(accelerated.encrypt_gcm_with_nonce(plaintext, iv, aad) == expected,
                "Large GCM record has different ciphertext or tag");
        std::vector<uint8_t> fixedOutput(size + 29, 0x55);
        require(fixed.encrypt_with_nonce_into(plaintext, iv, fixedOutput.data(), fixedOutput.size()) == expected.size() &&
                    std::equal(expected.begin(), expected.end(), fixedOutput.begin()) && fixedOutput.back() == 0x55,
                "Large fixed AAD GCM record differs");

        const auto cbc = accelerated.encrypt_cbc(plaintext);
        std::vector<uint8_t> output(size + 1, 0x55);
        require(accelerated.decrypt_cbc_into(cbc, output.data(), output.size()) == size &&
                    std::equal(plaintext.begin(), plaintext.end(), output.begin()) && output.back() == 0x55,
                "Large CBC record differs");
    }

    const std::vector<uint8_t> plaintext(splitThreshold + 35, 0xa2);
    const auto cbc = accelerated.encrypt_cbc(plaintext);
    auto concurrentCbc = std::async(std::launch::async, [&] { return accelerated.decrypt_cbc(cbc); });
    auto gcm = accelerated.encrypt_gcm_with_nonce(plaintext, nonce, aad);
    require(concurrentCbc.get() == plaintext && software.decrypt_gcm(gcm, aad) == plaintext,
            "Concurrent large CBC/GCM record differs");
}

void checkGcmConcurrentFirstUse() {
    const std::vector<uint8_t> key(32, 0x54), plaintext(16384, 0x63), nonce(12, 0x27), aad(17, 0x8a);
    AES software(key, false), accelerated(key);
    const auto record = software.encrypt_gcm_with_nonce(plaintext, nonce, aad);
    const auto decrypt = [&] {
        std::vector<uint8_t> output(plaintext.size());
        return accelerated.decrypt_gcm_into(record, output.data(), output.size(), aad) == output.size() &&
               output == plaintext;
    };
    std::promise<void> start;
    auto ready = start.get_future();
    auto peer = std::async(std::launch::async, [&] { ready.wait(); return decrypt(); });
    start.set_value();
    require(decrypt() && peer.get(), "Concurrent GCM table initialization changed plaintext");
}

void checkLengthLimits() {
    for (bool siv : {false, true}) {
        const uint64_t maxData = siv ? (1ULL << 36) : (1ULL << 36) - 32;
        const uint64_t maxAad = siv ? (1ULL << 36) : std::numeric_limits<uint64_t>::max() / 8;
        rejects([&] { aes_detail::validateAeadLengths(maxData + 1, 0, siv); });
        rejects([&] { aes_detail::validateAeadLengths(0, maxAad + 1, siv); });
        rejects([&] { aes_detail::validateAeadLengths(std::numeric_limits<uint64_t>::max(), 0, siv); });
        aes_detail::validateAeadLengths(0, 0, siv);
        aes_detail::validateAeadLengths(17, 3, siv);
        if (sizeof(size_t) >= 8) {
            aes_detail::validateAeadLengths(maxData, 0, siv);
            aes_detail::validateAeadLengths(0, maxAad, siv);
        } else {
            rejects([&] { aes_detail::validateAeadLengths(maxData, 0, siv); });
            rejects([&] { aes_detail::validateAeadLengths(0, maxAad, siv); });
            rejects([&] { aes_detail::validateAeadLengths(0xFFFFFFF0ULL, 0, siv); });
        }
    }
}
}

int main() {
    try {
        std::string capturedOut, capturedErr;
        {
            Capture capture;
            checkLengthLimits();
            checkFixedGcmAad();
            checkLargeRecords();
            checkGcmConcurrentFirstUse();
            checkAuthenticationArithmetic(false);
            checkAuthenticationArithmetic(true);
            for (size_t keySize : {size_t(16), size_t(24), size_t(32)}) {
                const std::vector<uint8_t> key(keySize, 0);
                AES software(key, false), hardware(key, true);
                checkCbc(software); checkCbc(hardware);
                checkAead(software, keySize != 24); checkAead(hardware, keySize != 24);
                checkGcmOutputBuffer(software); checkGcmOutputBuffer(hardware);
                for (int iteration = 0; iteration < 4; ++iteration) {
                    std::unique_ptr<AES> heap(new AES(key, true));
                    AES copy(*heap);
                    const std::vector<uint8_t> block(16, 0);
                    require(copy.cipher(block) == software.cipher(block), "Heap/copy SIMD key storage changed output");
                    require(copy.invCipher(software.cipher(block)) == block, "Heap/copy SIMD decryption failed");
                    auto encrypted = copy.encrypt_cbc({});
                    require(software.decrypt_cbc(encrypted).empty(), "Empty CBC backend compatibility failed");
                }
            }
            capturedOut = capture.output.str(); capturedErr = capture.error.str();
        }
        require(capturedOut.empty() && capturedErr.empty(), "Library emits keys or plaintext to standard streams");
        std::cout << "Security regression tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Security regression failure: " << e.what() << '\n';
        return 1;
    }
}
