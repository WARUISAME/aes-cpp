#include "Sbox.h"

namespace {
// Eight independent GF(2^8) elements in the byte lanes of a word.
// Masks, loop bounds and memory addresses are independent of those elements.
constexpr uint64_t byteOnes = 0x0101010101010101ULL;
constexpr uint64_t byteLow7 = 0x7f * byteOnes;

uint64_t doubleLanes(uint64_t value) {
    const uint64_t carries = (value >> 7) & byteOnes;
    return ((value & byteLow7) << 1) ^ (carries * 0x1b);
}

uint64_t multiplyLanes(uint64_t lhs, uint64_t rhs) {
    uint64_t product = 0;
    for (unsigned int bit = 0; bit < 8; ++bit) {
        product ^= lhs & ((rhs & byteOnes) * 0xff);
        lhs = doubleLanes(lhs);
        rhs >>= 1;
    }
    return product;
}

uint64_t squareLanes(uint64_t value) {
    // The terms are the squared polynomial basis elements modulo 0x11b.
    return (value & byteOnes)
         ^ (((value >> 1) & byteOnes) * 0x04)
         ^ (((value >> 2) & byteOnes) * 0x10)
         ^ (((value >> 3) & byteOnes) * 0x40)
         ^ (((value >> 4) & byteOnes) * 0x1b)
         ^ (((value >> 5) & byteOnes) * 0x6c)
         ^ (((value >> 6) & byteOnes) * 0xab)
         ^ (((value >> 7) & byteOnes) * 0x9a);
}

uint64_t invertLanes(uint64_t value) {
    const uint64_t a2 = squareLanes(value);
    const uint64_t a3 = multiplyLanes(a2, value);
    const uint64_t a12 = squareLanes(squareLanes(a3));
    const uint64_t a15 = multiplyLanes(a12, a3);
    const uint64_t a240 = squareLanes(squareLanes(squareLanes(squareLanes(a15))));
    return multiplyLanes(multiplyLanes(a240, a12), a2);
}

template <unsigned int Shift>
uint64_t rotateLanes(uint64_t value) {
    constexpr uint64_t low = (0xff >> Shift) * byteOnes;
    return ((value & low) << Shift) | ((value & ~low) >> (8 - Shift));
}

uint64_t forward(uint64_t value) {
    const uint64_t inverted = invertLanes(value);
    return inverted ^ rotateLanes<1>(inverted) ^ rotateLanes<2>(inverted)
         ^ rotateLanes<3>(inverted) ^ rotateLanes<4>(inverted) ^ (0x63 * byteOnes);
}

uint64_t backward(uint64_t value) {
    return invertLanes(rotateLanes<1>(value) ^ rotateLanes<3>(value)
                      ^ rotateLanes<6>(value) ^ (0x05 * byteOnes));
}
}

uint8_t Sbox(uint8_t value) {
    return static_cast<uint8_t>(forward(value));
}

uint8_t invSbox(uint8_t value) {
    return static_cast<uint8_t>(backward(value));
}

uint32_t aes_detail::substituteWord(uint32_t word) {
    return static_cast<uint32_t>(forward(word));
}
