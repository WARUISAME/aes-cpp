bits 64
default rel

; Offsets in GcmX64Job. The C++ translation unit checks this layout.
%define job_input       0
%define job_output      8
%define job_bytes      16
%define job_round_keys 24
%define job_powers     32
%define job_halves     40
%define job_hash       48
%define job_counter    56
%define job_rounds     64

%macro enter_kernel 1
    align 32
    global %1
%1:
%ifidn __OUTPUT_FORMAT__,win64
    sub rsp, 152
.stack_allocated:
    %assign reg 6
    %rep 9
        vmovdqa [rsp + 16 * (reg - 6)], xmm %+ reg
        .xmm %+ reg %+ _saved:
        %assign reg reg + 1
    %endrep
%else
    mov rcx, rdi
%endif
%endmacro

%macro leave_kernel 0
    vzeroupper
%ifidn __OUTPUT_FORMAT__,win64
    %assign reg 6
    %rep 9
        vmovdqa xmm %+ reg, [rsp + 16 * (reg - 6)]
        %assign reg reg + 1
    %endrep
    add rsp, 152
%endif
    ret
.end:
%endmacro

%macro load_ctr_job 0
    mov rax, [rcx + job_input]
    mov r8, [rcx + job_output]
    mov rdx, [rcx + job_bytes]
    mov r9, [rcx + job_round_keys]
    mov r10, [rcx + job_counter]
    vmovdqu xmm13, [r10]
%endmacro

; xmm13 holds the nonce with the counter in native order, so an increment
; wraps only the counter word. The AES input uses network byte order.
%macro start_ctr_batch 1
    vmovdqu xmm14, [r9]
    %assign state 0
    %rep %1
        vpshufb xmm %+ state, xmm13, [counter_reverse]
        vpaddd xmm13, xmm13, [counter_step]
        vpxor xmm %+ state, xmm %+ state, xmm14
        %assign state state + 1
    %endrep
%endmacro

%macro aes_round 2
    vmovdqu xmm14, [r9 + 16 * (%1)]
    %assign state 0
    %rep %2
        vaesenc xmm %+ state, xmm %+ state, xmm14
        %assign state state + 1
    %endrep
%endmacro

; Finish rounds %2 through Nr-1 and apply the last round. The subtract
; leaves flags set for the caller's loop branch.
%macro finish_ctr_batch 2
    %assign key_index %2
    %rep 10 - %2
        aes_round key_index, %1
        %assign key_index key_index + 1
    %endrep
    cmp qword [rcx + job_rounds], 10
    jne %%more12
    vmovdqu xmm14, [r9 + 160]
    jmp %%store
%%more12:
    aes_round 10, %1
    aes_round 11, %1
    cmp qword [rcx + job_rounds], 12
    jne %%more14
    vmovdqu xmm14, [r9 + 192]
    jmp %%store
%%more14:
    aes_round 12, %1
    aes_round 13, %1
    vmovdqu xmm14, [r9 + 224]
%%store:
    %assign state 0
    %rep %1
        vaesenclast xmm %+ state, xmm %+ state, xmm14
        vpxor xmm %+ state, xmm %+ state, [rax + 16 * state]
        vmovdqu [r8 + 16 * state], xmm %+ state
        %assign state state + 1
    %endrep
    add rax, 16 * %1
    add r8, 16 * %1
    sub rdx, 16 * %1
%endmacro

; The standalone CTR pass keeps the counter in network order. Most batches
; only need to update its low byte. If any of the eight increments would
; carry, use the full 32-bit addition and then switch back to network order.
%macro ctr_loop 1
    vmovdqu xmm10, [r9 + 16 * %1]
    align 32
%%batch:
    cmp r10b, 248
    jae %%carry
    vmovdqa xmm0, xmm13
    vpaddb xmm4, xmm13, [counter_step4_be]
    vpaddb xmm2, xmm13, [counter_step2_be]
    vpaddb xmm6, xmm4, [counter_step2_be]
    vpaddb xmm1, xmm0, xmm11
    vpaddb xmm3, xmm2, xmm11
    vpaddb xmm5, xmm4, xmm11
    vpaddb xmm7, xmm6, xmm11
    vpaddb xmm13, xmm13, [counter_step8_be]
    %assign state 0
    %rep 8
        vpxor xmm %+ state, xmm %+ state, xmm12
        %assign state state + 1
    %endrep
%%encrypt:
    add r10d, 8
    %assign key_index 1
    %rep %1 - 1
        aes_round key_index, 8
        %assign key_index key_index + 1
    %endrep
    %assign state 0
    %rep 8
        vaesenclast xmm %+ state, xmm %+ state, xmm10
        vpxor xmm %+ state, xmm %+ state, [rax + 16 * state]
        vmovdqu [r8 + 16 * state], xmm %+ state
        %assign state state + 1
    %endrep
    add rax, 128
    add r8, 128
    sub rdx, 128
    jnz %%batch
    jmp .done
%%carry:
    vpshufb xmm13, xmm13, [counter_reverse]
    start_ctr_batch 8
    vpshufb xmm13, xmm13, [counter_reverse]
    jmp %%encrypt
%endmacro

; xmm6/xmm7/xmm8 accumulate the low, high, and Karatsuba products.
; xmm10 is the reflected Montgomery accumulator between batches.
%macro start_hash_batch 0
    vpxor xmm6, xmm6, xmm6
    vpxor xmm7, xmm7, xmm7
    vpxor xmm8, xmm8, xmm8
%endmacro

%macro hash_block 3
    vmovdqu xmm9, %1
    vpshufb xmm9, xmm9, [ghash_reverse]
%if %3
    vpxor xmm9, xmm9, xmm10
%endif
    vpshufd xmm11, xmm9, 0x4e
    vpxor xmm11, xmm11, xmm9
    vpclmulqdq xmm12, xmm9, [r10 + 16 * (%2)], 0
    vpxor xmm6, xmm6, xmm12
    vpclmulqdq xmm12, xmm9, [r10 + 16 * (%2)], 0x11
    vpxor xmm7, xmm7, xmm12
    ; Two Karatsuba halves share a 16-byte slot. Use the high half of the
    ; key operand for the odd power index and the low half for the even one.
    vpclmulqdq xmm12, xmm11, [r11 + 16 * ((%2) / 2)], (((%2) & 1) << 4)
    vpxor xmm8, xmm8, xmm12
%endmacro

%macro hash_input_batch 1
    start_hash_batch
    %assign block 0
    %rep %1
        hash_block [rax + 16 * block], %1 - 1 - block, block = 0
        %assign block block + 1
    %endrep
    reduce_hash_batch
    add rax, 16 * %1
%endmacro

; Same Montgomery reduction as reduceGhashProduct in AES.cpp. Fold the
; two halves with x^63 + x^62 + x^57, then keep the upper 128 bits.
%macro reduce_hash_batch 0
    vpxor xmm9, xmm6, xmm7
    vpxor xmm9, xmm9, xmm8
    vpslldq xmm8, xmm9, 8
    vpsrldq xmm9, xmm9, 8
    vpxor xmm6, xmm6, xmm8
    vpxor xmm7, xmm7, xmm9

    vpsllq xmm8, xmm6, 63
    vpsllq xmm9, xmm6, 62
    vpxor xmm8, xmm8, xmm9
    vpsllq xmm9, xmm6, 57
    vpxor xmm8, xmm8, xmm9
    vpslldq xmm9, xmm8, 8
    vpxor xmm6, xmm6, xmm9
    vpsrldq xmm8, xmm8, 8

    vpsrlq xmm9, xmm6, 1
    vpsrlq xmm10, xmm6, 2
    vpxor xmm9, xmm9, xmm10
    vpsrlq xmm10, xmm6, 7
    vpxor xmm9, xmm9, xmm10
    vpxor xmm7, xmm7, xmm8
    vpxor xmm6, xmm6, xmm9
    vpxor xmm10, xmm7, xmm6
%endmacro

%ifidn __OUTPUT_FORMAT__,win64
section .rdata rdata align=16
%else
section .rodata align=16
%endif
ghash_reverse:   db 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
counter_reverse: db 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
counter_step:    dd 0,0,0,1
counter_step1_be: dq 0, 0x0100000000000000
counter_step2_be: dq 0, 0x0200000000000000
counter_step4_be: dq 0, 0x0400000000000000
counter_step8_be: dq 0, 0x0800000000000000

section .text align=32
; Bulk kernel entry points take a positive number of complete batches.
; Key, state and I/O addresses need not be aligned.
enter_kernel aes_cpp_gcm_ghash32
    mov rax, [rcx + job_input]
    mov rdx, [rcx + job_bytes]
    mov r10, [rcx + job_powers]
    mov r11, [rcx + job_halves]
    mov r8, [rcx + job_hash]
    vmovdqu xmm10, [r8]
    cmp rdx, 512
    jb .tail
    align 32
.batch:
    hash_input_batch 32
    sub rdx, 512
    cmp rdx, 512
    jae .batch
.tail:
    test edx, 256
    jz .eight
    hash_input_batch 16
.eight:
    test edx, 128
    jz .save
    hash_input_batch 8
.save:
    vmovdqu [r8], xmm10
    leave_kernel

enter_kernel aes_cpp_gcm_ctr8
    load_ctr_job
    mov r10d, [r10 + 12]
    vpshufb xmm13, xmm13, [counter_reverse]
    vmovdqa xmm11, [counter_step1_be]
    vmovdqu xmm12, [r9]
    cmp qword [rcx + job_rounds], 10
    je .key10
    cmp qword [rcx + job_rounds], 12
    je .key12
    ctr_loop 14
.key12:
    ctr_loop 12
.key10:
    ctr_loop 10
.done:
    leave_kernel

enter_kernel aes_cpp_gcm_encrypt6
    load_ctr_job
    mov r10, [rcx + job_powers]
    mov r11, [rcx + job_halves]
    mov r9, [rcx + job_hash]
    vmovdqu xmm10, [r9]
    mov r9, [rcx + job_round_keys]
    align 32
.batch:
    start_ctr_batch 6
    cmp r8, [rcx + job_output]
    je .first
    ; The next AES batch and the previous ciphertext hash are independent.
    start_hash_batch
    %assign block 0
    %rep 6
        aes_round block + 1, 6
        hash_block [r8 - 96 + 16 * block], 5 - block, block = 0
        %assign block block + 1
    %endrep
    reduce_hash_batch
    jmp .rest
.first:
    %assign key_index 1
    %rep 6
        aes_round key_index, 6
        %assign key_index key_index + 1
    %endrep
.rest:
    finish_ctr_batch 6, 7
    jnz .batch

    start_hash_batch
    %assign block 0
    %rep 6
        hash_block [r8 - 96 + 16 * block], 5 - block, block = 0
        %assign block block + 1
    %endrep
    reduce_hash_batch
    mov r9, [rcx + job_hash]
    vmovdqu [r9], xmm10
    leave_kernel

%ifidn __OUTPUT_FORMAT__,win64
%macro unwind 1
section .xdata rdata align=4
%1 %+ _unwind:
    db 1, %1 %+ .xmm14_saved - %1, 20, 0
    %assign reg 14
    %rep 9
        db %1 %+ .xmm %+ reg %+ _saved - %1, (reg << 4) | 8
        dw reg - 6
        %assign reg reg - 1
    %endrep
    db %1 %+ .stack_allocated - %1, 1
    dw 152 / 8
section .pdata rdata align=4
    dd %1 wrt ..imagebase
    dd %1 %+ .end wrt ..imagebase
    dd %1 %+ _unwind wrt ..imagebase
%endmacro

unwind aes_cpp_gcm_ghash32
unwind aes_cpp_gcm_ctr8
unwind aes_cpp_gcm_encrypt6
%else
section .note.GNU-stack noalloc noexec nowrite progbits
%endif

