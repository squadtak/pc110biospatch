#!/usr/bin/env python3
"""IBM PC110 BIOS patch: 32MB memory module support (with POST code display)

Usage:
    python pc110_32mbpostpatch.py <input BIOS> <output BIOS>

The input must be the 256KB PC110 BIOS image this patch was made for
(SHA-256 below). The output is a complete 256KB image to flash.

What it changes
  * RAM sizing: a 32MB module uses two 16MB banks (RAS2+RAS3). The BIOS sized
    the banks in the order 0,2,1,3, but the chipset (VLSI SCAMP) stacks them
    0,1,2,3, so a 2-bank module was misdetected and POST crashed. The banks
    are now sized in the chipset order: 4 + 32MB -> 32384 KB.
  * Easy-Setup Config > Memory "Installed" is computed from the chipset bank
    registers (it showed 4MB for the 32MB module).
  * The C&T 65535 linear frame buffer is decoded at 16+N, 32+N and 48+N MB
    (ADDHI = A24|A25 from the system ASIC), so its 31MB copy overlaps DRAM
    with a 32MB module and Windows hangs. The video BIOS now reports the 47MB
    copy, and the memory count stops at 31MB (31360 KB) ...
  * ... unless the ADDHI hardware mod is detected at boot. With the mod
    (65535 ADDHI = A25 | (A24 & !A23), e.g. one PI5A3157 switch: S = A23,
    B0 = the ASIC's ADDHI, B1 = CPU A25, A -> 65535 ADDHI) the window is only
    at 47/63MB and all 32MB are used. The same image works on both boards.
  * The memory count shows its progress ("nnnnn KB") while it runs.
  * Every POST code is shown as two hex digits, white on red, at the
    bottom-right corner of the screen.

New code lives in zero padding of the F000 segment (F000:E070-E2AF) and is
reached by jumps; the F000 checksum byte is F000:E2B0. The SMM and video BIOS
changes keep their byte sums.
"""
import hashlib
import sys

INPUT_SHA256 = "88231c649a21b1da11a16b91a34a19e96594bf13703ca36479615e76d298bff6"
OUTPUT_SHA256 = "f7d1c9fd5111cf86dfd3ec7187808f8750043c221d08079a1ae63d70b60df57d"
SIZE = 0x40000
F000 = 0x30000            # file offset of F000:0000
E000 = 0x20000            # file offset of E000:0000 (video BIOS at C000 is copied from here)
CHECKSUM = 0x3E2B0        # F000:E2B0, makes the F000 segment sum zero


def code(listing):
    """Bytes of a listing: hex before ';' on each line."""
    return bytes.fromhex("".join(l.split(";")[0] for l in listing.splitlines()))


def ZERO(n):
    return bytes(n)


# (file offset, original bytes, new bytes)
PATCHES = [
    # Video BIOS: linear frame buffer base byte 1Fh -> 2Fh (XR08 is still F8h; the base
    # reported to display drivers becomes 47MB, an alias of the window with no DRAM)
    (0x201CB, "1f", code('''
    2f  ; C000:01CB  data
    ''')),

    # Video BIOS: last INT3 filler byte CCh -> BCh, keeps the video BIOS byte sum
    (0x28DFF, "cc", code('''
    bc  ; C000:8DFF  data
    ''')),

    # SMM (Easy-Setup 'Installed', AX=5380h BH=89h CH=6): card size from chipset reg 03h
    # (E900:3202 'mov al,..' keeps its opcode; the CH=7 immediate at 320Ah becomes 05h
    # so the E000 byte sum is unchanged). Runs from the SMRAM copy of E000:9000-FC4F.
    (0x2C202, "b004e85a32eb02b0e9", code('''
    b0 03     ; E900:3202  mov al,0x3
    e8 d2 31  ; E900:3204  call 0x63d9
    eb 1a     ; E900:3207  jmp 0x3223
    b0 05     ; E900:3209  mov al,0x5
    ''')),

    # SMM: card ID lookup, compacted (same result as the original 31-byte routine)
    (0x2C214, "2aff8ad880e303d1e32e8b", code('''
    8a d8           ; E900:3214  mov bl,al
    83 e3 03        ; E900:3216  and bx,0x3
    2e 8a 9f 1f 32  ; E900:3219  mov bl,BYTE PTR cs:[bx+0x321f]
    c3              ; E900:321E  ret
    ''')),

    # SMM: card size table by ID pins {8,4,4,0} MB
    (0x2C21F, "9f333283", code('''
    08 04 04 00  ; E900:321F  data
    ''')),

    # SMM: card MB = sum over the two reg 03h nibbles of (1 << (n & 7)) >> 1
    (0x2C223, "fbff740bf7c30080740581e3ff7ff9c30800040004000000", code('''
    31 db     ; E900:3223  xor bx,bx
    8a d0     ; E900:3225  mov dl,al
    8a ca     ; E900:3227  mov cl,dl
    80 e1 07  ; E900:3229  and cl,0x7
    b0 01     ; E900:322C  mov al,0x1
    d2 e0     ; E900:322E  shl al,cl
    d0 e8     ; E900:3230  shr al,1
    00 c3     ; E900:3232  add bl,al
    c0 ea 04  ; E900:3234  shr dl,0x4
    75 ee     ; E900:3237  jne 0x3227
    eb d3     ; E900:3239  jmp 0x320e
    ''')),

    # RAM sizing (F000:3836): bank register = 2 + (cl & 2)/2 ...      (was cl & 1)
    (0x338A2, "01", code('''
    02  ; F000:38A2  data
    ''')),

    # RAM sizing: ... high nibble if cl & 1  (was cl & 2) -> banks sized 0,1,2,3, the order
    # the chipset stacks them (the original 0,2,1,3 broke 2-bank 32MB modules)
    (0x338AD, "02", code('''
    01  ; F000:38AD  data
    ''')),

    # POST code routine (port 190h/80h): jump to the POST code display
    (0x355AD, "9c52ba9001", code('''
    e9 50 8b  ; F000:55AD  jmp 0xe100
    90        ; F000:55B0  nop
    90        ; F000:55B1  nop
    ''')),

    # Extended memory count loop (protected mode): jump to the count hook
    (0x36095, "83c340fe064c00", code('''
    e9 d8 7f  ; F000:6095  jmp 0xe070
    90        ; F000:6098  nop
    90        ; F000:6099  nop
    90        ; F000:609A  nop
    90        ; F000:609B  nop
    ''')),

    # Count hook (zero padding): progress display every 64KB; at 31MB (BX=7800h) run the
    # ADDHI mod test and stop the count there unless the mod was found
    (0x3E070, ZERO(27), code('''
    83 c3 40     ; F000:E070  add bx,0x40
    e8 ba 01     ; F000:E073  call 0xe230
    81 fb 00 78  ; F000:E076  cmp bx,0x7800
    74 07        ; F000:E07A  je 0xe083
    fe 06 4c 00  ; F000:E07C  inc BYTE PTR ds:0x4c
    e9 19 80     ; F000:E080  jmp 0x609c
    e8 da 00     ; F000:E083  call 0xe160
    74 f4        ; F000:E086  je 0xe07c
    e9 1e 80     ; F000:E088  jmp 0x60a9
    ''')),

    # POST code display: 2 hex digits, white on red, bottom-right of the text screen
    # (B800:0F9C; protected mode uses the BIOS GDT selector 28h = B8000h)
    (0x3E100, ZERO(76), code('''
    9c              ; F000:E100  pushf
    52              ; F000:E101  push dx
    50              ; F000:E102  push ax
    06              ; F000:E103  push es
    57              ; F000:E104  push di
    ba 00 b8        ; F000:E105  mov dx,0xb800
    0f 01 e7        ; F000:E108  smsw di
    f7 c7 01 00     ; F000:E10B  test di,0x1
    74 03           ; F000:E10F  je 0xe114
    ba 28 00        ; F000:E111  mov dx,0x28
    8e c2           ; F000:E114  mov es,dx
    bf 9c 0f        ; F000:E116  mov di,0xf9c
    8a e0           ; F000:E119  mov ah,al
    c0 e8 04        ; F000:E11B  shr al,0x4
    04 30           ; F000:E11E  add al,0x30
    3c 39           ; F000:E120  cmp al,0x39
    76 02           ; F000:E122  jbe 0xe126
    04 07           ; F000:E124  add al,0x7
    26 88 05        ; F000:E126  mov BYTE PTR es:[di],al
    26 c6 45 01 4f  ; F000:E129  mov BYTE PTR es:[di+0x1],0x4f
    8a c4           ; F000:E12E  mov al,ah
    24 0f           ; F000:E130  and al,0xf
    04 30           ; F000:E132  add al,0x30
    3c 39           ; F000:E134  cmp al,0x39
    76 02           ; F000:E136  jbe 0xe13a
    04 07           ; F000:E138  add al,0x7
    26 88 45 02     ; F000:E13A  mov BYTE PTR es:[di+0x2],al
    26 c6 45 03 4f  ; F000:E13E  mov BYTE PTR es:[di+0x3],0x4f
    5f              ; F000:E143  pop di
    07              ; F000:E144  pop es
    58              ; F000:E145  pop ax
    ba 90 01        ; F000:E146  mov dx,0x190
    e9 66 74        ; F000:E149  jmp 0x55b2
    ''')),

    # ADDHI mod test. 65535 linear window (XR08=F8h) at 31MB = no mod (ADDHI = A24|A25),
    # only at 47MB = mod (ADDHI = A25 | (A24 & !A23)). The card banks (reg 03h) are off
    # during the test, so DRAM at 31MB cannot collide with VRAM. ZF=1: mod found.
    (0x3E160, ZERO(194), code('''
    66 60                          ; F000:E160  pushad
    06                             ; F000:E162  push es
    0f a0                          ; F000:E163  push fs
    0f 20 c0                       ; F000:E165  mov eax,cr0
    66 89 c5                       ; F000:E168  mov ebp,eax
    66 0d 00 00 00 60              ; F000:E16B  or eax,0x60000000
    0f 22 c0                       ; F000:E171  mov cr0,eax
    0f 09                          ; F000:E174  wbinvd
    e6 fb                          ; F000:E176  out 0xfb,al
    b0 03                          ; F000:E178  mov al,0x3
    e6 ec                          ; F000:E17A  out 0xec,al
    e4 ed                          ; F000:E17C  in al,0xed
    88 c3                          ; F000:E17E  mov bl,al
    b0 03                          ; F000:E180  mov al,0x3
    e6 ec                          ; F000:E182  out 0xec,al
    30 c0                          ; F000:E184  xor al,al
    e6 ed                          ; F000:E186  out 0xed,al
    e6 f9                          ; F000:E188  out 0xf9,al
    31 c9                          ; F000:E18A  xor cx,cx
    ba d6 03                       ; F000:E18C  mov dx,0x3d6
    b0 08                          ; F000:E18F  mov al,0x8
    ee                             ; F000:E191  out dx,al
    42                             ; F000:E192  inc dx
    ec                             ; F000:E193  in al,dx
    88 c7                          ; F000:E194  mov bh,al
    b0 f8                          ; F000:E196  mov al,0xf8
    ee                             ; F000:E198  out dx,al
    4a                             ; F000:E199  dec dx
    b0 0b                          ; F000:E19A  mov al,0xb
    ee                             ; F000:E19C  out dx,al
    42                             ; F000:E19D  inc dx
    ec                             ; F000:E19E  in al,dx
    88 c1                          ; F000:E19F  mov cl,al
    0c 10                          ; F000:E1A1  or al,0x10
    ee                             ; F000:E1A3  out dx,al
    66 b8 00 00 f0 01              ; F000:E1A4  mov eax,0x1f00000
    e8 35 00                       ; F000:E1AA  call 0xe1e2
    d0 d5                          ; F000:E1AD  rcl ch,1
    66 b8 00 00 f0 02              ; F000:E1AF  mov eax,0x2f00000
    e8 2a 00                       ; F000:E1B5  call 0xe1e2
    d0 d5                          ; F000:E1B8  rcl ch,1
    88 c8                          ; F000:E1BA  mov al,cl
    ee                             ; F000:E1BC  out dx,al
    4a                             ; F000:E1BD  dec dx
    b0 08                          ; F000:E1BE  mov al,0x8
    ee                             ; F000:E1C0  out dx,al
    42                             ; F000:E1C1  inc dx
    88 f8                          ; F000:E1C2  mov al,bh
    ee                             ; F000:E1C4  out dx,al
    e6 fb                          ; F000:E1C5  out 0xfb,al
    b0 03                          ; F000:E1C7  mov al,0x3
    e6 ec                          ; F000:E1C9  out 0xec,al
    88 d8                          ; F000:E1CB  mov al,bl
    e6 ed                          ; F000:E1CD  out 0xed,al
    e6 f9                          ; F000:E1CF  out 0xf9,al
    0f 09                          ; F000:E1D1  wbinvd
    66 89 e8                       ; F000:E1D3  mov eax,ebp
    0f 22 c0                       ; F000:E1D6  mov cr0,eax
    80 fd 01                       ; F000:E1D9  cmp ch,0x1
    0f a1                          ; F000:E1DC  pop fs
    07                             ; F000:E1DE  pop es
    66 61                          ; F000:E1DF  popad
    c3                             ; F000:E1E1  ret
    a3 52 00                       ; F000:E1E2  mov ds:0x52,ax
    66 c1 e8 10                    ; F000:E1E5  shr eax,0x10
    a2 54 00                       ; F000:E1E9  mov ds:0x54,al
    88 26 57 00                    ; F000:E1EC  mov BYTE PTR ds:0x57,ah
    6a 50                          ; F000:E1F0  push 0x50
    0f a1                          ; F000:E1F2  pop fs
    64 66 8b 36 00 00              ; F000:E1F4  mov esi,DWORD PTR fs:0x0
    64 66 c7 06 00 00 3c c3 a5 5a  ; F000:E1FA  mov DWORD PTR fs:0x0,0x5aa5c33c
    66 6a 00                       ; F000:E204  pushd 0x0
    66 5f                          ; F000:E207  pop edi
    64 66 8b 3e 00 00              ; F000:E209  mov edi,DWORD PTR fs:0x0
    64 66 89 36 00 00              ; F000:E20F  mov DWORD PTR fs:0x0,esi
    66 81 ff 3c c3 a5 5a           ; F000:E215  cmp edi,0x5aa5c33c
    74 02                          ; F000:E21C  je 0xe220
    f8                             ; F000:E21E  clc
    c3                             ; F000:E21F  ret
    f9                             ; F000:E220  stc
    c3                             ; F000:E221  ret
    ''')),

    # Count progress: 'nnnnn KB' one row below the cursor, where the BIOS then prints
    # 'nnnnn KB OK'; hardware cursor on the first digit; nothing on a warm boot
    (0x3E230, ZERO(121), code('''
    60              ; F000:E230  pusha
    1e              ; F000:E231  push ds
    06              ; F000:E232  push es
    6a 18           ; F000:E233  push 0x18
    1f              ; F000:E235  pop ds
    a1 72 00        ; F000:E236  mov ax,ds:0x72
    3d 34 12        ; F000:E239  cmp ax,0x1234
    74 67           ; F000:E23C  je 0xe2a5
    3d dc fe        ; F000:E23E  cmp ax,0xfedc
    74 62           ; F000:E241  je 0xe2a5
    3d 78 56        ; F000:E243  cmp ax,0x5678
    74 5d           ; F000:E246  je 0xe2a5
    a0 51 00        ; F000:E248  mov al,ds:0x51
    fe c0           ; F000:E24B  inc al
    f6 26 4a 00     ; F000:E24D  mul BYTE PTR ds:0x4a
    02 06 50 00     ; F000:E251  add al,BYTE PTR ds:0x50
    80 d4 00        ; F000:E255  adc ah,0x0
    d1 e0           ; F000:E258  shl ax,1
    03 06 4e 00     ; F000:E25A  add ax,WORD PTR ds:0x4e
    89 c7           ; F000:E25E  mov di,ax
    d1 e8           ; F000:E260  shr ax,1
    89 c1           ; F000:E262  mov cx,ax
    8b 16 63 00     ; F000:E264  mov dx,WORD PTR ds:0x63
    b0 0e           ; F000:E268  mov al,0xe
    ee              ; F000:E26A  out dx,al
    42              ; F000:E26B  inc dx
    88 e8           ; F000:E26C  mov al,ch
    ee              ; F000:E26E  out dx,al
    4a              ; F000:E26F  dec dx
    b0 0f           ; F000:E270  mov al,0xf
    ee              ; F000:E272  out dx,al
    42              ; F000:E273  inc dx
    88 c8           ; F000:E274  mov al,cl
    ee              ; F000:E276  out dx,al
    6a 28           ; F000:E277  push 0x28
    07              ; F000:E279  pop es
    8d 87 80 02     ; F000:E27A  lea ax,[bx+0x280]
    be 0a 00        ; F000:E27E  mov si,0xa
    b9 05 00        ; F000:E281  mov cx,0x5
    83 c7 08        ; F000:E284  add di,0x8
    31 d2           ; F000:E287  xor dx,dx
    f7 f6           ; F000:E289  div si
    80 ca 30        ; F000:E28B  or dl,0x30
    26 88 15        ; F000:E28E  mov BYTE PTR es:[di],dl
    83 ef 02        ; F000:E291  sub di,0x2
    e2 f1           ; F000:E294  loop 0xe287
    26 c6 45 0c 20  ; F000:E296  mov BYTE PTR es:[di+0xc],0x20
    26 c6 45 0e 4b  ; F000:E29B  mov BYTE PTR es:[di+0xe],0x4b
    26 c6 45 10 42  ; F000:E2A0  mov BYTE PTR es:[di+0x10],0x42
    07              ; F000:E2A5  pop es
    1f              ; F000:E2A6  pop ds
    61              ; F000:E2A7  popa
    c3              ; F000:E2A8  ret
    ''')),
]


def main():
    if len(sys.argv) != 3:
        sys.exit(f"usage: python {sys.argv[0]} <input BIOS> <output BIOS>")
    src, dst = sys.argv[1], sys.argv[2]
    d = bytearray(open(src, "rb").read())
    if len(d) != SIZE:
        sys.exit(f"{src}: {len(d)} bytes, expected {SIZE} (256KB PC110 BIOS image)")
    if hashlib.sha256(d).hexdigest() != INPUT_SHA256:
        sys.exit(f"{src}: not the BIOS image this patch was made for (SHA-256 differs)")
    vb_len = d[E000 + 2] * 512
    sums = (sum(d[E000:E000 + 0x10000]) & 0xFF, sum(d[E000:E000 + vb_len]) & 0xFF)

    for off, old, new in PATCHES:
        old = bytes.fromhex(old) if isinstance(old, str) else old
        assert len(old) == len(new), hex(off)
        assert d[off:off + len(old)] == old, f"unexpected bytes at {off:#07x}"
        d[off:off + len(new)] = new

    assert d[CHECKSUM] == 0
    d[CHECKSUM] = -sum(d[F000:F000 + 0x10000]) & 0xFF
    assert sum(d[F000:F000 + 0x10000]) & 0xFF == 0
    assert (sum(d[E000:E000 + 0x10000]) & 0xFF, sum(d[E000:E000 + vb_len]) & 0xFF) == sums
    assert hashlib.sha256(d).hexdigest() == OUTPUT_SHA256

    open(dst, "wb").write(d)
    print(f"wrote {dst} (SHA-256 {OUTPUT_SHA256})")


if __name__ == "__main__":
    main()
