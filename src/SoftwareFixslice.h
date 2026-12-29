#pragma once
#include <cstddef>
#include <cstdint>

/*
 * Adapted from Alexandre Adomnicai's fully fixsliced two-block AES.
 * https://github.com/aadomn/aes/tree/master/opt32/fixslicing
 * The existing AES key schedule is converted to the fixsliced layout.
 *
 * MIT License
 *
 * Copyright (c) 2020 Alexandre Adomnicai
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

namespace aes_detail {
namespace fixslice {
#define ROR(x,y)   (((x) >> (y)) | ((x) << (32 - (y))))

#define BYTE_ROR_6(x)           \
 ((((x) >> 6) & 0x03030303) | (((x) & 0x3f3f3f3f) << 2))

#define BYTE_ROR_4(x)           \
 ((((x) >> 4) & 0x0f0f0f0f) | (((x) & 0x0f0f0f0f) << 4))

#define BYTE_ROR_2(x)           \
 ((((x) >> 2) & 0x3f3f3f3f) | (((x) & 0x03030303) << 6))

inline void swapMove(uint32_t& a, uint32_t& b, uint32_t mask, unsigned shift) {
    const uint32_t exchange = (b ^ (a >> shift)) & mask;
    b ^= exchange;
    a ^= exchange << shift;
}

#define LE_LOAD_32(x)           \
    ((((uint32_t)((x)[3])) << 24) |       \
     (((uint32_t)((x)[2])) << 16) |       \
     (((uint32_t)((x)[1])) << 8) |        \
      ((uint32_t)((x)[0])))

#define LE_STORE_32(x, y)         \
 (x)[0] = (y) & 0xff;          \
 (x)[1] = ((y) >> 8) & 0xff;        \
 (x)[2] = ((y) >> 16) & 0xff;        \
 (x)[3] = (y) >> 24;

/******************************************************************************
* Packs two 128-bit input blocs in0, in1 into the 256-bit internal state out
* where the bits are packed as follows:
* out[0] = b_24 b_56 b_88 b_120 || ... || b_0 b_32 b_64 b_96
* out[1] = b_25 b_57 b_89 b_121 || ... || b_1 b_33 b_65 b_97
* out[2] = b_26 b_58 b_90 b_122 || ... || b_2 b_34 b_66 b_98
* out[3] = b_27 b_59 b_91 b_123 || ... || b_3 b_35 b_67 b_99
* out[4] = b_28 b_60 b_92 b_124 || ... || b_4 b_36 b_68 b_100
* out[5] = b_29 b_61 b_93 b_125 || ... || b_5 b_37 b_69 b_101
* out[6] = b_30 b_62 b_94 b_126 || ... || b_6 b_38 b_70 b_102
* out[7] = b_31 b_63 b_95 b_127 || ... || b_7 b_39 b_71 b_103
******************************************************************************/
inline void packing(uint32_t* out, const unsigned char* in0,
        const unsigned char* in1) {

    out[0] = LE_LOAD_32(in0);
    out[1] = LE_LOAD_32(in1);
    out[2] = LE_LOAD_32(in0 + 4);
    out[3] = LE_LOAD_32(in1 + 4);
    out[4] = LE_LOAD_32(in0 + 8);
    out[5] = LE_LOAD_32(in1 + 8);
    out[6] = LE_LOAD_32(in0 + 12);
    out[7] = LE_LOAD_32(in1 + 12);
    swapMove(out[1], out[0], 0x55555555, 1);
    swapMove(out[3], out[2], 0x55555555, 1);
    swapMove(out[5], out[4], 0x55555555, 1);
    swapMove(out[7], out[6], 0x55555555, 1);
    swapMove(out[2], out[0], 0x33333333, 2);
    swapMove(out[3], out[1], 0x33333333, 2);
    swapMove(out[6], out[4], 0x33333333, 2);
    swapMove(out[7], out[5], 0x33333333, 2);
    swapMove(out[4], out[0], 0x0f0f0f0f, 4);
    swapMove(out[5], out[1], 0x0f0f0f0f, 4);
    swapMove(out[6], out[2], 0x0f0f0f0f, 4);
    swapMove(out[7], out[3], 0x0f0f0f0f, 4);
}

/******************************************************************************
* Unpacks the 256-bit internal state in two 128-bit blocs out0, out1.
******************************************************************************/
inline void unpacking(unsigned char* out0, unsigned char* out1, uint32_t* in) {

    swapMove(in[4], in[0], 0x0f0f0f0f, 4);
    swapMove(in[5], in[1], 0x0f0f0f0f, 4);
    swapMove(in[6], in[2], 0x0f0f0f0f, 4);
    swapMove(in[7], in[3], 0x0f0f0f0f, 4);
    swapMove(in[2], in[0], 0x33333333, 2);
    swapMove(in[3], in[1], 0x33333333, 2);
    swapMove(in[6], in[4], 0x33333333, 2);
    swapMove(in[7], in[5], 0x33333333, 2);
    swapMove(in[1], in[0], 0x55555555, 1);
    swapMove(in[3], in[2], 0x55555555, 1);
    swapMove(in[5], in[4], 0x55555555, 1);
    swapMove(in[7], in[6], 0x55555555, 1);
    LE_STORE_32(out0, in[0]);
    LE_STORE_32(out0 + 4, in[2]);
    LE_STORE_32(out0 + 8, in[4]);
    LE_STORE_32(out0 + 12, in[6]);
    LE_STORE_32(out1, in[1]);
    LE_STORE_32(out1 + 4, in[3]);
    LE_STORE_32(out1 + 8, in[5]);
    LE_STORE_32(out1 + 12, in[7]);
}

/******************************************************************************
* XOR the round key to the internal state. The round keys are expected to be
* pre-computed and to be packed in the fixsliced representation.
******************************************************************************/
inline void ark(uint32_t* state, const uint32_t* rkey) {
    for(int i = 0; i < 8; i++)
        state[i] ^= rkey[i];
}

/******************************************************************************
* Bitsliced implementation of the AES Sbox based on Boyar, Peralta and Calik.
* See http://www.cs.yale.edu/homes/peralta/CircuitStuff/SLP_AES_113.txt
* Note that the 4 NOT (^= 0xffffffff) are moved to the key schedule.
******************************************************************************/
inline void sbox(uint32_t* state) {
    uint32_t t0, t1, t2, t3, t4, t5,
        t6, t7, t8, t9, t10, t11, t12,
        t13, t14, t15, t16, t17;
    t0            = state[3] ^ state[5];
    t1            = state[0] ^ state[6];
    t2            = t1 ^ t0;
    t3            = state[4] ^ t2;
    t4            = t3 ^ state[5];
    t5            = t2 & t4;
    t6            = t4 ^ state[7];
    t7            = t3 ^ state[1];
    t8            = state[0] ^ state[3];
    t9            = t7 ^ t8;
    t10            = t8 & t9;
    t11            = state[7] ^ t9;
    t12            = state[0] ^ state[5];
    t13            = state[1] ^ state[2];
    t14            = t4 ^ t13;
    t15            = t14 ^ t9;
    t16            = t0 & t15;
    t17            = t16 ^ t10;
    state[1]    = t14 ^ t12;
    state[2]    = t12 & t14;
    state[2]     ^= t10;
    state[4]    = t13 ^ t9;
    state[5]    = t1 ^ state[4];
    t3            = t1 & state[4];
    t10            = state[0] ^ state[4];
    t13         ^= state[7];
    state[3]     ^= t13;
    t16            = state[3] & state[7];
    t16         ^= t5;
    t16         ^= state[2];
    state[1]     ^= t16;
    state[0]     ^= t13;
    t16            = state[0] & t11;
    t16         ^= t3;
    state[2]     ^= t16;
    state[2]     ^= t10;
    state[6]     ^= t13;
    t10            = state[6] & t13;
    t3             ^= t10;
    t3             ^= t17;
    state[5]     ^= t3;
    t3            = state[6] ^ t12;
    t10            = t3 & t6;
    t5             ^= t10;
    t5             ^= t7;
    t5             ^= t17;
    t7            = t5 & state[5];
    t10            = state[2] ^ t7;
    t7             ^= state[1];
    t5             ^= state[1];
    t16            = t5 & t10;
    state[1]     ^= t16;
    t17            = state[1] & state[0];
    t11            = state[1] & t11;
    t16            = state[5] ^ state[2];
    t7             &= t16;
    t7             ^= state[2];
    t16            = t10 ^ t7;
    state[2]     &= t16;
    t10         ^= state[2];
    t10         &= state[1];
    t5             ^= t10;
    t10            = state[1] ^ t5;
    state[4]     &= t10;
    t11         ^= state[4];
    t1             &= t10;
    state[6]     &= t5;
    t10            = t5 & t13;
    state[4]     ^= t10;
    state[5]     ^= t7;
    state[2]     ^= state[5];
    state[5]    = t5 ^ state[2];
    t5            = state[5] & t14;
    t10            = state[5] & t12;
    t12            = t7 ^ state[2];
    t4             &= t12;
    t2             &= t12;
    t3             &= state[2];
    state[2]     &= t6;
    state[2]     ^= t4;
    t13            = state[4] ^ state[2];
    state[3]     &= t7;
    state[1]     ^= t7;
    state[5]     ^= state[1];
    t6            = state[5] & t15;
    state[4]     ^= t6;
    t0             &= state[5];
    state[5]    = state[1] & t9;
    state[5]     ^= state[4];
    state[1]     &= t8;
    t6            = state[1] ^ state[5];
    t0             ^= state[1];
    state[1]    = t3 ^ t0;
    t15            = state[1] ^ state[3];
    t2             ^= state[1];
    state[0]    = t2 ^ state[5];
    state[3]    = t2 ^ t13;
    state[1]    = state[3] ^ state[5];
    //state[1]     ^= 0xffffffff;
    t0             ^= state[6];
    state[5]    = t7 & state[7];
    t14            = t4 ^ state[5];
    state[6]    = t1 ^ t14;
    state[6]     ^= t5;
    state[6]     ^= state[4];
    state[2]    = t17 ^ state[6];
    state[5]    = t15 ^ state[2];
    state[2]     ^= t6;
    state[2]     ^= t10;
    //state[2]     ^= 0xffffffff;
    t14         ^= t11;
    t0             ^= t14;
    state[6]     ^= t0;
    //state[6]     ^= 0xffffffff;
    state[7]    = t1 ^ t0;
    //state[7]     ^= 0xffffffff;
    state[4]    = t14 ^ state[3];
}

/******************************************************************************
* Applies the ShiftRows transformation twice (i.e. SR^2) on the internal state.
******************************************************************************/
inline void double_shiftrows(uint32_t* state) {

    for(int i = 0; i < 8; i++)
        swapMove(state[i], state[i], 0x0f000f00, 4);
}

/******************************************************************************
* Computation of the MixColumns transformation in the fixsliced representation.
* For fully-fixsliced implementations, it is used for rounds i s.t. (i%4) == 0.
* For semi-fixsliced implementations, it is used for rounds i s.t. (i%2) == 0.
******************************************************************************/
inline void mixcolumns_0(uint32_t* state) {
    uint32_t t0, t1, t2, t3, t4;
    t3 = ROR(BYTE_ROR_6(state[0]),8);
    t0 = state[0] ^ t3;
    t1 = ROR(BYTE_ROR_6(state[7]),8);
    t2 = state[7] ^ t1;
    state[7] = ROR(BYTE_ROR_4(t2),16) ^ t1 ^ t0;
    t1 = ROR(BYTE_ROR_6(state[6]),8);
    t4 = t1 ^ state[6];
    state[6] = t2 ^ t0 ^ t1 ^ ROR(BYTE_ROR_4(t4),16);
    t1 = ROR(BYTE_ROR_6(state[5]),8);
    t2 = t1 ^ state[5];
    state[5] = t4 ^ t1 ^ ROR(BYTE_ROR_4(t2),16);
    t1 = ROR(BYTE_ROR_6(state[4]),8);
    t4 = t1 ^ state[4];
    state[4] = t2 ^ t0 ^ t1 ^ ROR(BYTE_ROR_4(t4),16);
    t1 = ROR(BYTE_ROR_6(state[3]),8);
    t2 = t1 ^ state[3];
    state[3] = t4 ^ t0 ^ t1 ^ ROR(BYTE_ROR_4(t2),16);
    t1 = ROR(BYTE_ROR_6(state[2]),8);
    t4 = t1 ^ state[2];
    state[2] = t2 ^ t1 ^ ROR(BYTE_ROR_4(t4),16);
    t1 = ROR(BYTE_ROR_6(state[1]),8);
    t2 = t1 ^ state[1];
    state[1] = t4 ^ t1 ^ ROR(BYTE_ROR_4(t2),16);
    state[0] = t2 ^ t3 ^ ROR(BYTE_ROR_4(t0),16);
}

/******************************************************************************
* Computation of the MixColumns transformation in the fixsliced representation.
* For fully-fixsliced implementations only, for round i s.t. (i%4) == 1.
******************************************************************************/
inline void mixcolumns_1(uint32_t* state) {
    uint32_t t0, t1, t2;
    t0 = state[0] ^ ROR(BYTE_ROR_4(state[0]),8);
    t1 = state[7] ^ ROR(BYTE_ROR_4(state[7]),8);
    t2 = state[6];
    state[6] = t1 ^ t0;
    state[7] ^= state[6] ^ ROR(t1,16);
    t1 =  ROR(BYTE_ROR_4(t2),8);
    state[6] ^= t1;
    t1 ^= t2;
    state[6] ^= ROR(t1,16);
    t2 = state[5];
    state[5] = t1;
    t1 =  ROR(BYTE_ROR_4(t2),8);
    state[5] ^= t1;
    t1 ^= t2;
    state[5] ^= ROR(t1,16);
    t2 = state[4];
    state[4] = t1 ^ t0;
    t1 =  ROR(BYTE_ROR_4(t2),8);
    state[4] ^= t1;
    t1 ^= t2;
    state[4] ^= ROR(t1,16);
    t2 = state[3];
    state[3] = t1 ^ t0;
    t1 =  ROR(BYTE_ROR_4(t2),8);
    state[3] ^= t1;
    t1 ^= t2;
    state[3] ^= ROR(t1,16);
    t2 = state[2];
    state[2] = t1;
    t1 = ROR(BYTE_ROR_4(t2),8);
    state[2] ^= t1;
    t1 ^= t2;
    state[2] ^= ROR(t1,16);
    t2 = state[1];
    state[1] = t1;
    t1 = ROR(BYTE_ROR_4(t2),8);
    state[1] ^= t1;
    t1 ^= t2;
    state[1] ^= ROR(t1,16);
    t2 = state[0];
    state[0] = t1;
    t1 = ROR(BYTE_ROR_4(t2),8);
    state[0] ^= t1;
    t1 ^= t2;
    state[0] ^= ROR(t1,16);
}

/******************************************************************************
* Computation of the MixColumns transformation in the fixsliced representation.
* For fully-fixsliced implementations only, for rounds i s.t. (i%4) == 2.
******************************************************************************/
inline void mixcolumns_2(uint32_t* state) {
    uint32_t t0, t1, t2, t3, t4;
    t3 = ROR(BYTE_ROR_2(state[0]),8);
    t0 = state[0] ^ t3;
    t1 = ROR(BYTE_ROR_2(state[7]),8);
    t2 = state[7] ^ t1;
    state[7] = ROR(BYTE_ROR_4(t2),16) ^ t1 ^ t0;
    t1 = ROR(BYTE_ROR_2(state[6]),8);
    t4 = t1 ^ state[6];
    state[6] = t2 ^ t0 ^ t1 ^ ROR(BYTE_ROR_4(t4),16);
    t1 = ROR(BYTE_ROR_2(state[5]),8);
    t2 = t1 ^ state[5];
    state[5] = t4 ^ t1 ^ ROR(BYTE_ROR_4(t2),16);
    t1 = ROR(BYTE_ROR_2(state[4]),8);
    t4 = t1 ^ state[4];
    state[4] = t2 ^ t0 ^ t1 ^ ROR(BYTE_ROR_4(t4),16);
    t1 = ROR(BYTE_ROR_2(state[3]),8);
    t2 = t1 ^ state[3];
    state[3] = t4 ^ t0 ^ t1 ^ ROR(BYTE_ROR_4(t2),16);
    t1 = ROR(BYTE_ROR_2(state[2]),8);
    t4 = t1 ^ state[2];
    state[2] = t2 ^ t1 ^ ROR(BYTE_ROR_4(t4),16);
    t1 = ROR(BYTE_ROR_2(state[1]),8);
    t2 = t1 ^ state[1];
    state[1] = t4 ^ t1 ^ ROR(BYTE_ROR_4(t2),16);
    state[0] = t2 ^ t3 ^ ROR(BYTE_ROR_4(t0),16);
}

/******************************************************************************
* Computation of the MixColumns transformation in the fixsliced representation.
* For fully-fixsliced implementations, it is used for rounds i s.t. (i%4) == 3.
* For semi-fixsliced implementations, it is used for rounds i s.t. (i%2) == 1.
* Based on Käsper-Schwabe, similar to https://github.com/Ko-/aes-armcortexm.
******************************************************************************/
inline void mixcolumns_3(uint32_t* state) {
    uint32_t t0, t1, t2;
    t0 = state[7] ^ ROR(state[7],8);
    t2 = state[0] ^ ROR(state[0],8);
    state[7] = t2 ^ ROR(state[7], 8) ^ ROR(t0, 16);
    t1 = state[6] ^ ROR(state[6],8);
    state[6] = t0 ^ t2 ^ ROR(state[6], 8) ^ ROR(t1,16);
    t0 = state[5] ^ ROR(state[5],8);
    state[5] = t1 ^ ROR(state[5],8) ^ ROR(t0,16);
    t1 = state[4] ^ ROR(state[4],8);
    state[4] = t0 ^ t2 ^ ROR(state[4],8) ^ ROR(t1,16);
    t0 = state[3] ^ ROR(state[3],8);
    state[3] = t1 ^ t2 ^ ROR(state[3],8) ^ ROR(t0,16);
    t1 = state[2] ^ ROR(state[2],8);
    state[2] = t0 ^ ROR(state[2],8) ^ ROR(t1,16);
    t0 = state[1] ^ ROR(state[1],8);
    state[1] = t1 ^ ROR(state[1],8) ^ ROR(t0,16);
    state[0] = t0 ^ ROR(state[0],8) ^ ROR(t2,16);
}

/******************************************************************************
* Applies ShiftRows^(-1) on a round key to match the fixsliced representation.
******************************************************************************/
inline void inv_shiftrows_1(uint32_t* rkey) {

    for(int i = 0; i < 8; i++) {
        swapMove(rkey[i], rkey[i], 0x0c0f0300, 4);
        swapMove(rkey[i], rkey[i], 0x33003300, 2);
    }
}
/******************************************************************************
* Applies ShiftRows^(-2) on a round key to match the fixsliced representation.
******************************************************************************/
inline void inv_shiftrows_2(uint32_t* rkey) {

    for(int i = 0; i < 8; i++)
        swapMove(rkey[i], rkey[i], 0x0f000f00, 4);
}

/******************************************************************************
* Applies ShiftRows^(-3) on a round key to match the fixsliced representation.
******************************************************************************/
inline void inv_shiftrows_3(uint32_t* rkey) {

    for(int i = 0; i < 8; i++) {
        swapMove(rkey[i], rkey[i], 0x030f0c00, 4);
        swapMove(rkey[i], rkey[i], 0x33003300, 2);
    }
}

inline void packRoundKey(uint32_t* output, const uint8_t* input, size_t round, size_t rounds) {
    packing(output, input, input);
    if (round == 0) return;
    if (round < rounds) {
        switch (round % 4) {
            case 1: inv_shiftrows_1(output); break;
            case 2: inv_shiftrows_2(output); break;
            case 3: inv_shiftrows_3(output); break;
        }
    }
    // These four complements are omitted by the S-box circuit.
    output[1] = ~output[1];
    output[2] = ~output[2];
    output[6] = ~output[6];
    output[7] = ~output[7];
}

inline void restoreSboxOutput(uint32_t* state) {
    state[1] = ~state[1];
    state[2] = ~state[2];
    state[6] = ~state[6];
    state[7] = ~state[7];
}

inline void inverseAffine(uint32_t* state) {
    uint32_t result[8];
    for (size_t i = 0; i < 8; ++i) {
        result[i] = state[(i + 1) % 8] ^ state[(i + 3) % 8] ^ state[(i + 6) % 8];
    }
    result[5] = ~result[5];
    result[7] = ~result[7];
    for (size_t i = 0; i < 8; ++i) state[i] = result[i];
}

inline void undoSbox(uint32_t* state) {
    // S-box = affine after inversion. Field inversion is self-inverse,
    // so inverse-affine on either side of the full S-box gives its inverse.
    restoreSboxOutput(state);
    inverseAffine(state);
    sbox(state);
    restoreSboxOutput(state);
    inverseAffine(state);
}

inline void mix(uint32_t* state, size_t index) {
    switch (index % 4) {
        case 0: mixcolumns_0(state); break;
        case 1: mixcolumns_1(state); break;
        case 2: mixcolumns_2(state); break;
        case 3: mixcolumns_3(state); break;
    }
}

inline void encrypt(const uint8_t* input0, const uint8_t* input1, uint8_t* output0, uint8_t* output1,
                    const uint32_t* keys, size_t rounds) {
    uint32_t state[8];
    packing(state, input0, input1);
    for (size_t round = 0; round + 1 < rounds; ++round) {
        ark(state, keys + 8 * round);
        sbox(state);
        mix(state, round);
    }
    ark(state, keys + 8 * (rounds - 1));
    sbox(state);
    if (rounds % 4 == 2) double_shiftrows(state);
    ark(state, keys + 8 * rounds);
    unpacking(output0, output1, state);
    volatile uint32_t* wipe = state;
    for (size_t i = 0; i < 8; ++i) wipe[i] = 0;
}

inline void decrypt(const uint8_t* input0, const uint8_t* input1, uint8_t* output0, uint8_t* output1,
                    const uint32_t* keys, size_t rounds) {
    uint32_t state[8];
    packing(state, input0, input1);
    ark(state, keys + 8 * rounds);
    if (rounds % 4 == 2) double_shiftrows(state);
    undoSbox(state);
    ark(state, keys + 8 * (rounds - 1));
    for (size_t round = rounds - 1; round > 0; --round) {
        // MixColumns has order four, including in each rotated layout.
        for (size_t step = 0; step < 3; ++step) mix(state, round - 1);
        undoSbox(state);
        ark(state, keys + 8 * (round - 1));
    }
    unpacking(output0, output1, state);
    volatile uint32_t* wipe = state;
    for (size_t i = 0; i < 8; ++i) wipe[i] = 0;
}

#undef ROR
#undef BYTE_ROR_6
#undef BYTE_ROR_4
#undef BYTE_ROR_2
#undef LE_LOAD_32
#undef LE_STORE_32
}
}
