#pragma once
#include <cstdint>
#include <vector>
#include "GFPoly.h"

uint8_t Sbox(uint8_t b);
uint8_t invSbox(uint8_t b);

namespace aes_detail {
uint32_t substituteWord(uint32_t word);
}
