%ifndef SHA256_INC
%define SHA256_INC

%define SHA256_W     0
%define SHA256_TAIL  256
%define SHA256_OUT   384
%define SHA256_LEN   392
%define SHA256_TOTAL 400
%define SHA256_FRAME 416

sha256_compress:
    sub rsp, 64
    mov [rsp + 0], eax
    mov [rsp + 4], ebx
    mov [rsp + 8], ecx
    mov [rsp + 12], edx
    mov [rsp + 16], esi
    mov [rsp + 20], edi
    mov [rsp + 24], ebp
    mov [rsp + 28], r8d

    xor r11d, r11d
.round:
    cmp r11d, 16
    jae .extend
    mov r12d, [r15 + r11*4]
    bswap r12d
    jmp .schedule
.extend:
    mov r12d, [r13 + r11*4 - 15*4]
    mov r9d, r12d
    ror r9d, 7
    mov r10d, r12d
    ror r10d, 18
    xor r9d, r10d
    mov r10d, r12d
    shr r10d, 3
    xor r9d, r10d
    add r9d, [r13 + r11*4 - 16*4]
    add r9d, [r13 + r11*4 - 7*4]

    mov r10d, [r13 + r11*4 - 2*4]
    mov r12d, r10d
    ror r10d, 17
    ror r12d, 19
    xor r10d, r12d
    mov r12d, [r13 + r11*4 - 2*4]
    shr r12d, 10
    xor r10d, r12d
    add r9d, r10d
    mov r12d, r9d
.schedule:
    mov [r13 + r11*4], r12d

    mov r9d, esi
    ror r9d, 6
    mov r10d, esi
    ror r10d, 11
    xor r9d, r10d
    mov r10d, esi
    ror r10d, 25
    xor r9d, r10d
    add r9d, r8d

    mov r10d, esi
    and r10d, edi
    mov r12d, esi
    not r12d
    and r12d, ebp
    xor r10d, r12d
    add r9d, r10d
    add r9d, [r14 + r11*4]
    add r9d, [r13 + r11*4]

    mov r10d, eax
    ror r10d, 2
    mov r12d, eax
    ror r12d, 13
    xor r10d, r12d
    mov r12d, eax
    ror r12d, 22
    xor r10d, r12d

    mov r12d, eax
    xor r12d, ebx
    and r12d, ecx
    add r10d, r12d
    mov r12d, eax
    and r12d, ebx
    add r10d, r12d

    mov r12d, ebp
    mov ebp, edi
    mov edi, esi
    mov esi, edx
    add esi, r9d
    mov edx, ecx
    mov ecx, ebx
    mov ebx, eax
    mov eax, r9d
    add eax, r10d
    mov r8d, r12d

    inc r11d
    cmp r11d, 64
    jb .round

    add eax, [rsp + 0]
    add ebx, [rsp + 4]
    add ecx, [rsp + 8]
    add edx, [rsp + 12]
    add esi, [rsp + 16]
    add edi, [rsp + 20]
    add ebp, [rsp + 24]
    add r8d, [rsp + 28]

    add rsp, 64
    ret

sha256:
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, SHA256_FRAME

    mov [rsp + SHA256_OUT], r8
    mov [rsp + SHA256_LEN], rdx
    mov [rsp + SHA256_TOTAL], rdx
    mov r15, rcx
    lea r13, [rsp + SHA256_W]
    lea r14, [rel sha256_k]

    mov eax, 0x6a09e667
    mov ebx, 0xbb67ae85
    mov ecx, 0x3c6ef372
    mov edx, 0xa54ff53a
    mov esi, 0x510e527f
    mov edi, 0x9b05688c
    mov ebp, 0x1f83d9ab
    mov r8d, 0x5be0cd19

.block:
    cmp qword [rsp + SHA256_LEN], 64
    jb .tail
    call sha256_compress
    add r15, 64
    sub qword [rsp + SHA256_LEN], 64
    jmp .block

.tail:
    lea r10, [rsp + SHA256_TAIL]
    xor r9d, r9d
.zero:
    mov qword [r10], 0
    add r10, 8
    inc r9d
    cmp r9d, 16
    jb .zero

    mov r11, [rsp + SHA256_LEN]
    lea r10, [rsp + SHA256_TAIL]
    mov r9, r15
.copy:
    test r11, r11
    jz .copied
    mov r13b, [r9]
    mov [r10], r13b
    inc r9
    inc r10
    dec r11
    jmp .copy
.copied:
    mov byte [r10], 0x80

    mov r9, [rsp + SHA256_TOTAL]
    shl r9, 3
    mov r10, r9
    bswap r10
    cmp qword [rsp + SHA256_LEN], 56
    jae .two

    mov [rsp + SHA256_TAIL + 56], r10
    lea r15, [rsp + SHA256_TAIL]
    lea r13, [rsp + SHA256_W]
    lea r14, [rel sha256_k]
    call sha256_compress
    jmp .finish

.two:
    mov [rsp + SHA256_TAIL + 120], r10
    lea r15, [rsp + SHA256_TAIL]
    lea r13, [rsp + SHA256_W]
    lea r14, [rel sha256_k]
    call sha256_compress
    add r15, 64
    call sha256_compress

.finish:
    mov r9, [rsp + SHA256_OUT]
    mov r10d, eax
    bswap r10d
    mov [r9], r10d
    mov r10d, ebx
    bswap r10d
    mov [r9 + 4], r10d
    mov r10d, ecx
    bswap r10d
    mov [r9 + 8], r10d
    mov r10d, edx
    bswap r10d
    mov [r9 + 12], r10d
    mov r10d, esi
    bswap r10d
    mov [r9 + 16], r10d
    mov r10d, edi
    bswap r10d
    mov [r9 + 20], r10d
    mov r10d, ebp
    bswap r10d
    mov [r9 + 24], r10d
    mov r10d, r8d
    bswap r10d
    mov [r9 + 28], r10d

    add rsp, SHA256_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret

sha256_hex:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 40

    mov r12, r8
    mov r8, rsp
    call sha256

    mov r13, r12
    xor r14d, r14d
.digit:
    movzx eax, byte [rsp + r14]
    mov ebx, eax
    shr eax, 4
    and ebx, 0x0f
    lea rdx, [rel sha256_hex_digits]
    mov al, [rdx + rax]
    mov [r13], al
    mov al, [rdx + rbx]
    mov [r13 + 1], al
    add r13, 2
    inc r14d
    cmp r14d, 32
    jb .digit
    mov byte [r13], 0

    add rsp, 40
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

sha256_k:
    dd 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    dd 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    dd 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    dd 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    dd 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    dd 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    dd 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    dd 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    dd 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    dd 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    dd 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    dd 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    dd 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    dd 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    dd 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    dd 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

sha256_hex_digits: db "0123456789abcdef"

%endif ; SHA256_INC
