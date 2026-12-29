bits 64

%ifidn __OUTPUT_FORMAT__,win64
    %define input rcx
    %define remaining rdx
    %define output r8
    %define keys r9
%else
    %define input rdi
    %define remaining rsi
    %define output rdx
    %define keys rcx
%endif

%macro round 1
    movdqu xmm8, [keys + 16 * %1]
    %assign state 0
    %rep 8
        aesdec xmm %+ state, xmm8
        %assign state state + 1
    %endrep
%endmacro

section .text align=32
global aes_cpp_cbc256_decrypt8
; The caller supplies a positive multiple of 128 bytes. input - 16 is the
; IV or the preceding ciphertext block. The 15 inverse round keys are
; contiguous and the input and output ranges are disjoint.
aes_cpp_cbc256_decrypt8:
%ifidn __OUTPUT_FORMAT__,win64
    sub rsp, 88
.stack_allocated:
    movdqa [rsp], xmm6
.xmm6_saved:
    movdqa [rsp + 16], xmm7
.xmm7_saved:
    movdqa [rsp + 32], xmm8
.xmm8_saved:
    movdqa [rsp + 48], xmm9
.xmm9_saved:
    movdqa [rsp + 64], xmm10
.xmm10_saved:
%endif
    movdqu xmm9, [keys]
    movdqu xmm10, [keys + 224]

align 32
.batch:
    %assign state 0
    %rep 8
        movdqu xmm %+ state, [input + 16 * state]
        pxor xmm %+ state, xmm9
        %assign state state + 1
    %endrep

    ; Fixed order keeps eight independent AES chains in registers.
    %assign key_index 1
    %rep 13
        round key_index
        %assign key_index key_index + 1
    %endrep

    %assign state 0
    %rep 8
        aesdeclast xmm %+ state, xmm10
        movdqu xmm8, [input + 16 * (state - 1)]
        pxor xmm %+ state, xmm8
        movdqu [output + 16 * state], xmm %+ state
        %assign state state + 1
    %endrep
    add input, 128
    add output, 128
    sub remaining, 128
    jnz .batch

%ifidn __OUTPUT_FORMAT__,win64
    movdqa xmm6, [rsp]
    movdqa xmm7, [rsp + 16]
    movdqa xmm8, [rsp + 32]
    movdqa xmm9, [rsp + 48]
    movdqa xmm10, [rsp + 64]
    add rsp, 88
%endif
    ret
.end:

%ifidn __OUTPUT_FORMAT__,win64
section .xdata rdata align=4
; Windows x64 unwind codes for the stack allocation and five saved XMMs.
cbc256_unwind:
    db 1, aes_cpp_cbc256_decrypt8.xmm10_saved - aes_cpp_cbc256_decrypt8, 11, 0
    %assign reg 10
    %rep 5
        db aes_cpp_cbc256_decrypt8.xmm %+ reg %+ _saved - aes_cpp_cbc256_decrypt8, (reg << 4) | 8
        dw reg - 6
        %assign reg reg - 1
    %endrep
    db aes_cpp_cbc256_decrypt8.stack_allocated - aes_cpp_cbc256_decrypt8, (10 << 4) | 2
    dw 0

section .pdata rdata align=4
    dd aes_cpp_cbc256_decrypt8 wrt ..imagebase
    dd aes_cpp_cbc256_decrypt8.end wrt ..imagebase
    dd cbc256_unwind wrt ..imagebase
%else
section .note.GNU-stack noalloc noexec nowrite progbits
%endif
