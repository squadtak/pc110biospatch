#!/usr/bin/env python3
"""IBM PC110 BIOS patch: 32MB memory module support

Usage:
    python pc110_32mbpatch.py <input BIOS> <output BIOS>
    python pc110_32mbpatch.py --check <input BIOS>
    python pc110_32mbpatch.py --no-version <input BIOS> <output BIOS>

Only Python is needed. The input is the 256KB PC110 BIOS image; the output
is a complete 256KB image to flash.

Messages
  patched <in> -> <out>
  already patched <in> -> <out>      (output = input, unchanged)
  not patched: other 32MB patch code already in (N bytes differ)
      an older version of this patch, or the other script of the pair
      (pc110_32mbpatch.py = without, pc110_32mbpostpatch.py = with the POST
      code display): patch the original BIOS instead
  not patched: F000:xxxx area in use
  not patched: unexpected bytes at <addresses>
  not patched: <file> is not 256KB
  On an error no output is written and the exit code is 1.

Version row: the row "32MB Patch  1.00" is written to the version table
of the Easy-Setup SystemBoard pop-up (F000:0080, "VERTAB2", the table the
Easy-Setup menu patch pc110_pmpatch.py shows; same format as pc110_verinfo.py
--add: a row with the same label is replaced, else the first blank row is
used). On a BIOS without the menu patch the table is created and stays unseen
until the menu patch is applied, which keeps its rows. An already patched
image without the row gets it ("already patched ... (version row added)").
--no-version leaves the table alone.

--check prints the state only:
  patched                                  exit code 0
  patched (other code: N bytes differ)     exit code 0
  not patched                              exit code 1
  unknown: <reason>                        exit code 2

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

Other patches: apply the TFT video BIOS patch (tftpatch.py) before this one
(it sets C000:01CB, which this patch overwrites). The LBA patch
(pc110_lbapatch.py) uses other places and can be applied before or after.

New code lives in zero padding of the F000 segment (F000:E070-E2AF) and is
reached by jumps. All checksums are computed from the patched image:
  * video BIOS: C000:0000-8CA7 sums to 0, checksum byte C000:8CA7
  * E000 segment (video BIOS + SMM code, file 20000-2FFFF) sums to 0, using
    C000:8DFF (INT3 filler after the video BIOS checksum range)
  * F000 segment sums to 0, checksum byte F000:E2B0 (zero padding)
"""
import sys

VB_SUM = (0x20000, 0x28CA7)   # video BIOS checksum range, checksum byte last
E000_SUM = (0x20000, 0x28DFF)  # E000 segment start, filler byte that balances it
F000_SUM = (0x30000, 0x3E2B0)   # F000 segment start, checksum byte F000:E2B0
FREE = (0x3E070, 0x3E2B0)     # F000:E070-E2B0, zero in the original BIOS
BANK_FIX = (0x338A2, 0x338AD)  # RAM sizing fix: in every version of this patch

VERSION = ("32MB Patch", "1.00")
VER_ROM = 0x30080              # F000:0080 version table: "VERTAB2\0" + 7 rows
VER_ROM_MAGIC = b"VERTAB2\0"   # of label 20 + 0 + value 4 + 0, then a balance byte
VER_MAGIC = b"VERINFO\0"       # the same rows in the packed Easy-Setup half
SLOTS, LABEL, VALUE = 7, 20, 4
SLOT = LABEL + VALUE + 2
TBL_LEN = len(VER_ROM_MAGIC) + SLOTS * SLOT
STUB_END = 0x2BF               # start of the LZW-packed Easy-Setup image

SITE = "site"   # original code/data must be there
AREA = "area"   # zero padding
BASE = "base"   # video BIOS linear base A24..A20: any value 00h-1Fh


def checksum(d, start, at, size):
    """Set d[at] so that d[start:start+size] sums to 0 (mod 256)."""
    d[at] = 0
    d[at] = -sum(d[start:start + size]) & 0xFF


def code(listing):
    """Bytes of a listing: hex before ';' on each line."""
    return bytes.fromhex("".join(l.split(";")[0] for l in listing.splitlines()))


# (file offset, address, kind, original bytes, new bytes or None = keep original)
PATCHES = [
    # Video BIOS: linear frame buffer base A31..A24 00h -> 02h (the video BIOS sets XR08
    # bit 7 = 65535 ADDHI when this byte is not 0, and adds it to the reported base)
    # was: 00
    (0x201B6, "C000:01B6", SITE, bytes.fromhex("00"), code('''
    02  ; C000:01B6  data
    ''')),

    # Video BIOS: linear frame buffer base A24..A20 (00h-1Fh) 0Ch (12MB) -> 0Fh. Together:
    # XR08 = F8h (window at 31MB without the mod, 47MB with it) and the base reported
    # to display drivers is 02F0h x 64KB = 47MB
    # was: any value 00h-1Fh (0ch in the original BIOS)
    (0x201CB, "C000:01CB", BASE, bytes.fromhex("0c"), code('''
    0f  ; C000:01CB  data
    ''')),

    # SMM (Easy-Setup 'Installed', AX=5380h BH=89h CH=6): card size from chipset reg 03h
    # (E900:3202 'mov al,..' keeps its opcode; the CH=7 immediate at 320Ah becomes 05h
    # so the E000 byte sum is unchanged). Runs from the SMRAM copy of E000:9000-FC4F.
    # was: b0 04 e8 5a 32 eb 02 b0 e9
    (0x2C202, "E900:3202", SITE, bytes.fromhex("b0 04 e8 5a 32 eb 02 b0 e9"), code('''
    b0 03     ; E900:3202  mov al,0x3
    e8 d2 31  ; E900:3204  call 0x63d9
    eb 1a     ; E900:3207  jmp 0x3223
    b0 05     ; E900:3209  mov al,0x5
    ''')),

    # SMM: card ID lookup, compacted (same result as the original 31-byte routine)
    # was: 2a ff 8a d8 80 e3 03 d1 e3 2e 8b
    (0x2C214, "E900:3214", SITE, bytes.fromhex("2a ff 8a d8 80 e3 03 d1 e3 2e 8b"), code('''
    8a d8           ; E900:3214  mov bl,al
    83 e3 03        ; E900:3216  and bx,0x3
    2e 8a 9f 1f 32  ; E900:3219  mov bl,BYTE PTR cs:[bx+0x321f]
    c3              ; E900:321E  ret
    ''')),

    # SMM: card size table by ID pins {8,4,4,0} MB
    # was: 9f 33 32 83
    (0x2C21F, "E900:321F", SITE, bytes.fromhex("9f 33 32 83"), code('''
    08 04 04 00  ; E900:321F  data
    ''')),

    # SMM: card MB = sum over the two reg 03h nibbles of (1 << (n & 7)) >> 1
    # was: fb ff 74 0b f7 c3 00 80 74 05 81 e3 ff 7f f9 c3 08 00 04 00 04 00 00 00
    (0x2C223, "E900:3223", SITE, bytes.fromhex("fb ff 74 0b f7 c3 00 80 74 05 81 e3 ff 7f f9 c3 08 00 04 00 04 00 00 00"), code('''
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
    # was: 01
    (0x338A2, "F000:38A2", SITE, bytes.fromhex("01"), code('''
    02  ; F000:38A2  data
    ''')),

    # RAM sizing: ... high nibble if cl & 1  (was cl & 2) -> banks sized 0,1,2,3, the order
    # the chipset stacks them (the original 0,2,1,3 broke 2-bank 32MB modules)
    # was: 02
    (0x338AD, "F000:38AD", SITE, bytes.fromhex("02"), code('''
    01  ; F000:38AD  data
    ''')),

    # POST code routine (port 190h/80h): jump to the POST code display
    # -> only in pc110_32mbpostpatch.py; must stay original here
    (0x355AD, "F000:55AD", SITE, bytes.fromhex("9c 52 ba 90 01"), None),

    # Extended memory count loop (protected mode): jump to the count hook
    # was: 83 c3 40 fe 06 4c 00
    (0x36095, "F000:6095", SITE, bytes.fromhex("83 c3 40 fe 06 4c 00"), code('''
    e9 d8 7f  ; F000:6095  jmp 0xe070
    90        ; F000:6098  nop
    90        ; F000:6099  nop
    90        ; F000:609A  nop
    90        ; F000:609B  nop
    ''')),

    # Count hook (zero padding): progress display every 64KB; at 31MB (BX=7800h) run the
    # ADDHI mod test and stop the count there unless the mod was found
    # was: zero padding
    (0x3E070, "F000:E070", AREA, bytes(27), code('''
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
    # -> only in pc110_32mbpostpatch.py; must stay original here
    (0x3E100, "F000:E100", AREA, bytes(76), None),

    # ADDHI mod test. 65535 linear window (XR08=F8h) at 31MB = no mod (ADDHI = A24|A25),
    # only at 47MB = mod (ADDHI = A25 | (A24 & !A23)). The card banks (reg 03h) are off
    # during the test, so DRAM at 31MB cannot collide with VRAM. ZF=1: mod found.
    # was: zero padding
    (0x3E160, "F000:E160", AREA, bytes(194), code('''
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
    # was: zero padding
    (0x3E230, "F000:E230", AREA, bytes(121), code('''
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


def lzw_dec(data):
    """Unpack the Easy-Setup image (GIF-style LZW, 9-12 bit codes)."""
    out, nbits, limit, nxt, table, prev, bp = bytearray(), 9, 0x200, 0x102, dict(), None, 0
    def expand(c):
        s = bytearray()
        while c > 0xFF:
            p, ch = table[c]
            s.append(ch)
            c = p
        s.append(c)
        return bytes(reversed(s))
    while bp + nbits <= len(data) * 8:
        c = 0
        for i in range(nbits):
            c |= ((data[(bp + i) >> 3] >> ((bp + i) & 7)) & 1) << i
        bp += nbits
        if c == 0x101:
            break
        if c == 0x100:
            nbits, limit, nxt, table, prev = 9, 0x200, 0x102, dict(), None
            continue
        if prev is None:
            out.append(c)
            prev = c
            continue
        s = expand(c) if c < nxt or c <= 0xFF else expand(prev) + expand(prev)[:1]
        out += s
        table[nxt] = (prev, s[0])
        nxt += 1
        prev = c
        if nxt >= limit and nbits < 12:
            nbits += 1
            limit <<= 1
    return bytes(out)


def ver_rows(d):
    """The 6 version rows [(label, value)]: from the F000 table, else from the
    packed Easy-Setup slots (menu patch without a table), else blank."""
    def parse(t):
        return [(t[i * SLOT:i * SLOT + LABEL].decode("latin1").rstrip(),
                 t[i * SLOT + LABEL + 1:i * SLOT + LABEL + 1 + VALUE].decode("latin1").rstrip())
                for i in range(SLOTS)]
    if bytes(d[VER_ROM:VER_ROM + 8]) == VER_ROM_MAGIC:
        return parse(bytes(d[VER_ROM + 8:VER_ROM + TBL_LEN]))
    try:
        es = lzw_dec(bytes(d[STUB_END:0x20000]))
        at = es.find(VER_MAGIC)
        if at >= 0:
            at += len(VER_MAGIC)
            return parse(es[at:at + SLOTS * SLOT])
    except Exception:
        pass
    return [("", "")] * SLOTS


def ver_add(d):
    """Write VERSION into the F000 table (byte sum of the table area kept).
    Returns None if done or already there, else the reason it was not written."""
    rows = ver_rows(d)
    label, value = VERSION
    if (label, value) in rows:
        return None
    idx = next((i for i, r in enumerate(rows) if r[0] == label), None)
    if idx is None:
        idx = next((i for i, r in enumerate(rows) if r == ("", "")), None)
    if idx is None:
        return "no blank version row"
    rows[idx] = (label, value)
    old = bytes(d[VER_ROM:VER_ROM + TBL_LEN + 1])
    if old != b"\xcc" * len(old) and old[:8] != VER_ROM_MAGIC:
        return "F000:0080 is in use"
    new = bytearray(VER_ROM_MAGIC)
    for l, v in rows:
        new += (l[:LABEL].ljust(LABEL) + "\0" + v[:VALUE].ljust(VALUE) + "\0").encode("latin1")
    new.append((sum(old) - sum(new)) & 0xFF)
    d[VER_ROM:VER_ROM + TBL_LEN + 1] = new
    return None


def state(d):
    """(state, detail), state = 'none' | 'patched' | 'other-code' | 'unknown'."""
    regions = [(off, name, kind, was, was if new is None else new)
               for off, name, kind, was, new in PATCHES]
    cur = lambda off, n: bytes(d[off:off + n])
    if all(cur(off, len(new)) == new for off, _, _, _, new in regions):
        return "patched", ""
    target = {off + i: b for off, _, _, _, new in regions for i, b in enumerate(new)}
    if any(d[o] == target[o] for o in BANK_FIX):
        n = sum(d[o] != b for o, b in target.items())
        return "other-code", "%d bytes differ" % n
    used = [i for i in range(FREE[0], FREE[1] + 1) if d[i]]
    if used:
        return "unknown", "F000:%04X area in use" % (used[0] - 0x30000)
    bad = [name for off, name, kind, was, _ in regions
           if (d[off] > 0x1F if kind == BASE else cur(off, len(was)) != was)]
    if bad:
        return "unknown", "unexpected bytes at " + "/".join(bad)
    return "none", ""


def main():
    args = [a for a in sys.argv[1:] if a != "--no-version"]
    ver = len(args) == len(sys.argv) - 1
    check = args[:1] == ["--check"]
    if len(args) != 2:
        sys.exit("usage: pc110_32mbpatch.py [--no-version] <in.bin> <out.bin> | --check <in.bin>")
    src = args[1] if check else args[0]
    d = bytearray(open(src, "rb").read())
    if len(d) != 0x40000:
        if check:
            print("unknown: %s is not 256KB" % src)
            sys.exit(2)
        sys.exit("not patched: %s is not 256KB" % src)

    st, detail = state(d)
    if check:
        print({"none": "not patched", "patched": "patched",
               "other-code": "patched (other code: %s)" % detail,
               "unknown": "unknown: " + detail}[st])
        sys.exit({"none": 1, "patched": 0, "other-code": 0, "unknown": 2}[st])
    dst = args[1]
    if st == "patched":
        note = ""
        if ver and VERSION not in ver_rows(d):
            why = ver_add(d)
            note = " (version row not written: %s)" % why if why else " (version row added)"
        open(dst, "wb").write(d)
        print("already patched %s -> %s%s" % (src, dst, note))
        return
    if st != "none":
        sys.exit("not patched: " + ("other 32MB patch code already in (%s)" % detail
                                    if st == "other-code" else detail))

    for off, _, _, _, new in PATCHES:
        if new is not None:
            d[off:off + len(new)] = new
    why = ver_add(d) if ver else None

    checksum(d, VB_SUM[0], VB_SUM[1], VB_SUM[1] + 1 - VB_SUM[0])    # video BIOS
    checksum(d, E000_SUM[0], E000_SUM[1], 0x10000)                   # E000 segment
    checksum(d, F000_SUM[0], F000_SUM[1], 0x10000)                   # F000 segment
    assert state(d)[0] == "patched"

    open(dst, "wb").write(d)
    print("patched %s -> %s%s" % (src, dst, " (version row not written: %s)" % why if why else ""))


if __name__ == "__main__":
    main()
