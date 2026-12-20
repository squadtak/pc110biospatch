"""IBM PC110 BIOS patch: INT 13h extensions (28-bit LBA)

usage: python pc110_lbapatch.py [--no-version] <in.bin> <out.bin>
       python pc110_lbapatch.py --check <in.bin>

Only Python is needed.  The input is the 256KB PC110 BIOS image (the original, or with the 32MB patch and / or the pm patch
applied, in any order); the output is a complete 256KB image to flash.
 - puts the code of tools/lba28.S (1584 bytes) at F000:0300 (0xCC filler; only its own bytes have to be free)
 - patches the two places that set the INT 13h vector so that they point to it
     F000:D04C  (file 0x3D04C)  main driver   mov es:[4Ch], 0D2D7h
     F000:94C8  (file 0x394C8)  PCMCIA driver mov ax, 952Ah   (card registration)
 - re-balances the F000 checksum (0x3FFFF); the byte sums of the lower and E000 halves are untouched
 - writes the row "LBA Patch 1.00" into the version table F000:0080 (Easy-Setup > Config > SystemBoard shows it once the
   pm patch is in; --no-version leaves the table alone)
 - says whether the input already has the patch and refuses to patch twice

Messages
  patched <in> -> <out>
  already patched <in> -> <out>      (output = input, unchanged; a missing version row is added)
  not patched: other LBA code already in (N bytes differ)
  not patched: F000:0300 area in use
  not patched: INT 13h sites ...
  not patched: <file> is not 256KB
  On an error no output is written and the exit code is 1.
--check prints the state only:  patched (exit code 0) / patched (other code: N bytes differ) (0) / not patched (1) / unknown: <reason> (2)
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
F000 = 0x30000
FH_OFF = int(os.environ.get('LBA_OFF', '0x300'), 0)
VERSION = ('LBA Patch', '1.00')
VER_ROM = 0x30080              # F000:0080 version table: "VERTAB2\0" + 7 rows of label 20 + 0 + value 4 + 0, then a balance byte
VER_ROM_MAGIC = b'VERTAB2\0'    # (the pm patch shows it in Easy-Setup; the 32MB patch writes its row the same way)
SLOTS, LABEL, VALUE = 7, 20, 4
SLOT = LABEL + VALUE + 2
TBL_LEN = len(VER_ROM_MAGIC) + SLOTS * SLOT
AREA_END = 0x1F00           # F000:0300-1EFF is 0xCC filler in the original (other patches use the part above this one)
PATCH_MAIN = 0x3D04C        # imm16 = D2D7
PATCH_CARD = 0x394C8        # imm16 = 952A

# The machine code of tools/lba28.S assembled for F000:0300 (1584 bytes), embedded as plain bytes: this file is stand-alone,
# only Python is needed.  Set LBA_SRC / LBA_DEFS / LBA_OFF to assemble tools/lba28.S (or another source) instead (GNU as /
# objcopy / objdump / nm of msys2 ucrt64 on PATH).  After changing lba28.S, `python pc110_lbapatch.py --print-code` prints a
# new FH_CODE block to paste here.
FH_CODE = bytes.fromhex("""
    80 fa 80 72 77 80 fc 41 73 1d 80 fc 02 74 11 80 fc 03 74 0c 80 fc 04 74 07 80 fc 08 74 02 eb 5c
    e8 15 00 73 57 eb 60 80 fc 48 77 50 80 fc 45 74 4b 80 fc 46 74 46 eb 4f 50 53 51 06 e8 24 00 73
    05 e8 49 d7 eb 03 e8 dc 98 26 8a 47 02 26 8a 4f 04 30 e4 d3 e0 3d 00 01 73 03 f8 eb 01 f9 07 59
    5b 58 c3 e8 9d 8f 72 13 06 e8 5c 9a 72 0b 26 83 3e 97 00 00 74 03 07 f8 c3 07 f9 c3 e8 e4 ff 73
    03 e9 53 cf e9 a3 91 1e 06 60 83 ec 28 89 e5 fc 16 07 89 e7 b9 14 00 31 c0 f3 ab 81 7e 3c 47 bb
    75 11 81 7e 3e 00 f0 75 0a 81 66 40 d5 08 81 4e 40 02 02 8b 46 36 f7 46 40 00 02 74 01 fb 80 fc
    02 0f 84 89 02 80 fc 03 0f 84 88 02 80 fc 04 0f 84 87 02 80 fc 08 0f 84 44 02 80 fc 41 74 60 80
    fc 42 0f 84 04 01 80 fc 43 0f 84 03 01 80 fc 44 0f 84 0b 01 80 fc 47 0f 84 0a 01 eb 6b 88 46 37
    bb 40 00 8e c3 26 a2 74 00 83 66 40 fe 84 c0 74 04 83 4e 40 01 83 c4 28 61 07 1f cf c6 46 37 21
    bb 40 00 8e c3 26 c6 06 74 00 00 83 66 40 fe 83 c4 28 61 07 1f cf b0 01 eb c3 8a 46 05 eb be 81
    7e 30 aa 55 75 f0 e8 e1 02 72 eb e8 c1 03 9c e8 83 03 9d 72 e1 f7 46 16 00 02 74 da c7 46 30 55
    aa c7 46 34 01 00 eb b4 e8 bf 02 72 c9 e8 9f 03 9c e8 61 03 9d 72 bf f7 46 16 00 02 74 b8 8b 5e
    2a 8b 0f 83 f9 1a 72 ae b8 1a 00 83 f9 1e 72 03 b8 1e 00 89 07 c7 47 02 02 00 8b 46 0a 89 47 04
    c7 47 06 00 00 8b 46 0e 89 47 08 c7 47 0a 00 00 8b 46 14 89 47 0c c7 47 0e 00 00 8b 46 18 89 47
    10 8b 46 1a 89 47 12 c7 47 14 00 00 c7 47 16 00 00 c7 47 18 00 02 83 f9 1e 72 0a c7 47 1a ff ff
    c7 47 1c ff ff 30 c0 e9 13 ff c6 46 06 20 eb 19 8a 46 36 3c 02 0f 83 3d ff c6 46 06 30 eb 0a c6
    46 06 40 eb 04 c6 46 06 00 e8 1e 02 0f 82 26 ff 8b 5e 2a 80 3f 10 0f 82 1c ff 8b 4f 02 85 c9 0f
    84 13 ff 83 f9 7f 0f 87 0c ff 89 4e 20 8b 47 0c 0b 47 0e 0f 85 ff fe 8b 47 08 8b 57 0a 89 46 1c
    89 56 1e 01 c8 83 d2 00 0f 82 ea fe 81 fa 00 10 0f 87 e2 fe 72 06 85 c0 0f 85 da fe 89 46 24 89
    56 26 e8 aa 02 9c e8 6c 02 9d 0f 82 c8 fe f7 46 16 00 02 0f 84 bf fe 8b 46 26 3b 46 1a 77 0c 72
    0f 8b 46 24 3b 46 18 77 02 eb 05 b0 04 e9 6d fe 8b 5e 2a 8b 4f 02 8a 46 06 24 20 74 20 8b 47 04
    8b 57 06 89 46 24 89 56 26 21 d0 83 f8 ff 0f 84 84 fe 89 c8 c1 e0 09 48 03 46 24 72 28 80 7e 06
    00 74 1d e8 b4 02 9c e8 0b 02 9d 8e 5e 3a 8b 5e 2a 8b 46 22 89 47 02 0f 82 5f fe 30 c0 e9 1d fe
    30 c0 e9 18 fe b0 09 e9 13 fe 8a 56 32 e8 73 fd 73 03 e9 98 d4 e9 2d 96 51 52 26 8b 07 3d 00 40
    76 03 b8 00 40 26 8a 4f 02 30 ed f7 e1 b9 ff 00 f7 f1 48 3d ff 03 76 03 b8 ff 03 5a 59 c3 e8 c9
    ff e8 d4 ff 88 c5 25 00 03 c1 e8 02 26 0a 47 0e 88 c1 89 4e 34 b8 40 00 8e c0 26 8a 16 75 00 b6
    fe 89 56 32 c7 46 36 00 00 30 c0 e9 af fd c6 46 06 20 eb 0a c6 46 06 30 eb 04 c6 46 06 40 e8 c9
    00 0f 82 d1 fd e8 82 ff 26 8a 47 0e 88 46 08 e8 86 ff 89 46 0a 8b 4e 34 88 c8 24 3f 0f 84 a5 00
    3a 46 08 0f 87 9e 00 88 46 0c 88 e8 88 cc c0 ec 06 3b 46 0a 0f 87 8d 00 8b 56 32 80 fe fe 0f 87
    94 fd 88 76 0d bb ff 00 f7 e3 8a 5e 0d 30 ff 01 d8 83 d2 00 8a 5e 08 89 d7 f7 e3 89 d6 50 89 f8
    f7 e3 01 f0 89 c2 58 8a 5e 0c fe cb 30 ff 01 d8 83 d2 00 89 46 1c 89 56 1e 8a 46 36 84 c0 0f 84
    54 fd 3c 7f 0f 87 4e fd 30 e4 89 46 20 89 c1 8b 46 30 89 46 24 8b 46 38 89 46 26 80 7e 06 40 74
    0d 89 c8 c1 e0 09 48 03 46 24 0f 82 d7 fe e8 69 01 9c e8 c0 00 9d 8b 46 22 88 46 36 0f 82 1a fd
    30 c0 e9 d8 fc b0 04 e9 d3 fc 06 6a 40 07 88 d0 24 7f 26 3a 06 75 00 07 73 48 e8 26 fc 73 16 c7
    46 00 f0 01 c7 46 02 f6 03 88 d0 24 01 c0 e0 04 88 46 04 f8 c3 06 e8 6f 96 72 26 26 a1 97 00 07
    89 46 00 ba 76 03 3d 70 01 74 0d ba f6 03 3d f0 01 74 05 89 c2 83 c2 0e 89 56 02 c6 46 04 00 f8
    c3 07 f9 c3 51 56 be 40 00 31 c9 ec 88 c4 20 dc 38 fc 74 0d e2 f5 4e 75 f0 c6 46 05 80 5e 59 f9
    c3 5e 59 f8 c3 8b 56 00 83 c2 07 b3 80 30 ff eb d3 8b 56 00 83 c2 07 b3 c0 b7 40 eb c7 8b 56 02
    ec ec ec ec c3 8b 56 00 83 c2 06 ee eb ef 8b 56 02 b0 0a ee c3 06 6a 40 07 26 a0 76 00 07 24 0f
    0c 08 8b 56 02 ee c3 a8 21 75 02 f8 c3 a8 20 74 06 c6 46 05 cc f9 c3 8b 56 00 42 ec b4 10 a8 40
    75 08 b4 04 a8 14 75 02 b4 20 88 66 05 f9 c3 e8 bc ff e8 90 ff 72 5d b0 a0 0a 46 04 e8 a6 ff e8
    8f ff 72 50 8b 56 00 83 c2 07 b0 ec ee e8 8d ff e8 72 ff 72 3f a8 01 75 04 a8 08 75 06 c6 46 05
    01 f9 c3 16 07 8d 7e 08 8b 56 00 b9 07 00 f3 6d b9 2a 00 e8 20 00 ed 89 46 16 b9 0a 00 e8 16 00
    ed 89 46 18 ed 89 46 1a b9 c2 00 e8 08 00 83 c2 07 ec f8 c3 f9 c3 ed e2 fd c3 c7 46 22 00 00 e8
    4c ff e8 20 ff 0f 82 99 00 8a 46 1f 24 0f 0c e0 0a 46 04 e8 2f ff e8 18 ff 0f 82 85 00 8b 56 00
    83 c2 02 8a 46 20 ee 42 8a 46 1c ee 42 8a 46 1d ee 42 8a 46 1e ee 83 c2 02 8a 46 06 ee e8 fd fe
    80 7e 06 40 74 46 e8 dc fe 72 57 e8 19 ff 72 52 a8 08 74 4a 8b 56 00 b9 00 01 80 7e 06 20 75 0a
    c4 7e 24 f3 6d 89 7e 24 eb 08 c5 76 24 f3 6f 89 76 24 ff 46 22 ff 4e 20 75 cc 80 7e 06 30 75 0a
    e8 a2 fe 72 1d e8 df fe 72 18 f8 c3 e8 96 fe 72 11 e8 d3 fe 72 0c 8b 46 20 89 46 22 f8 c3 c6 46
    05 20 f9 c3 90 90 90 90 90 90 90 90 90 90 90 90
""")


def asm_at(src, addr, defs=()):
    """GNU as (16-bit) -> bytes for load address `addr`.  The binutils here have no x86 ELF linker: PC16 relocations
    against absolute ROM addresses are fixed up by hand (same method as tools/pc110_ps2menupatch.py in bios_addmenu)."""
    with tempfile.TemporaryDirectory() as t:
        o, bn = os.path.join(t, 'a.o'), os.path.join(t, 'a.bin')
        subprocess.check_call(['as', '-o', o] + ['--defsym=%s' % d for d in defs] + [os.path.join(HERE, src)])
        subprocess.check_call(['objcopy', '-O', 'binary', '-j', '.text', o, bn])
        code = bytearray(open(bn, 'rb').read())
        for line in subprocess.check_output(['objdump', '-r', o]).decode().splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == 'R_X86_64_16' and parts[2] == '.text':
                off = int(parts[0], 16)
                v = int.from_bytes(code[off:off + 2], 'little')
                code[off:off + 2] = ((v + addr) & 0xFFFF).to_bytes(2, 'little')
            if len(parts) >= 2 and parts[1] == 'R_X86_64_PC16':
                off = int(parts[0], 16)
                v = int.from_bytes(code[off:off + 2], 'little')
                target = (v - off) & 0xFFFF
                code[off:off + 2] = ((target - (addr + off + 2)) & 0xFFFF).to_bytes(2, 'little')
        sym = {}
        for line in subprocess.check_output(['nm', o]).decode().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] in 'tT' and parts[2] != '.text':
                sym[parts[2]] = addr + int(parts[0], 16)
        return bytes(code), sym


def ver_rows(d):
    if bytes(d[VER_ROM:VER_ROM + 8]) != VER_ROM_MAGIC:
        return [('', '')] * SLOTS
    t = bytes(d[VER_ROM + 8:VER_ROM + 8 + SLOTS * SLOT])
    return [(t[i * SLOT:i * SLOT + LABEL].decode('latin1').rstrip(),
             t[i * SLOT + LABEL + 1:i * SLOT + LABEL + 1 + VALUE].decode('latin1').rstrip()) for i in range(SLOTS)]


def ver_add(d):
    """Write VERSION into the F000 table (the byte sum of the table area is kept).  None if done or already there,
    else the reason it was not written."""
    rows = ver_rows(d)
    label, value = VERSION
    if (label, value) in rows:
        return None
    idx = next((i for i, r in enumerate(rows) if r[0] == label), None)
    if idx is None:
        idx = next((i for i, r in enumerate(rows) if r == ('', '')), None)
    if idx is None:
        return 'no blank version row'
    rows[idx] = (label, value)
    old = bytes(d[VER_ROM:VER_ROM + TBL_LEN + 1])
    if old != b'\xcc' * len(old) and old[:8] != VER_ROM_MAGIC:
        return 'F000:0080 is in use'
    new = bytearray(VER_ROM_MAGIC)
    for l, v in rows:
        new += (l[:LABEL].ljust(LABEL) + '\0' + v[:VALUE].ljust(VALUE) + '\0').encode('latin1')
    new.append((sum(old) - sum(new)) & 0xFF)
    d[VER_ROM:VER_ROM + TBL_LEN + 1] = new
    return None


def lba_state(b, code):
    """(state, detail): is the LBA28 patch in the image `b`?  state = 'none' | 'patched' | 'other-code' | 'unknown'.
    The patch = both INT 13h vector sites point to FH (F000:FH_OFF) and the FH area holds the code."""
    m = int.from_bytes(b[PATCH_MAIN:PATCH_MAIN + 2], 'little')
    c = int.from_bytes(b[PATCH_CARD:PATCH_CARD + 2], 'little')
    area = b[F000 + FH_OFF:F000 + FH_OFF + len(code)]
    if m == 0xD2D7 and c == 0x952A:
        if all(x == 0xCC for x in b[F000 + FH_OFF:F000 + FH_OFF + len(code)]):      # only its own bytes (APM / charging code sit above)
            return 'none', ''
        return 'unknown', 'F000:%04X area in use' % FH_OFF
    if m == FH_OFF and c == FH_OFF:
        if area == code:
            return 'patched', ''
        return 'other-code', '%d bytes differ' % sum(x != y for x, y in zip(area, code))
    return 'unknown', 'INT 13h sites %04X/%04X' % (m, c)


def main():
    if sys.argv[1:] == ['--print-code']:        # tools/lba28.S -> a new FH_CODE block (needs GNU as)
        code, sym = asm_at('lba28.S', 0x300, [])
        assert sym['fh'] == 0x300
        print('FH_CODE = bytes.fromhex("""')
        print('\n'.join('    ' + code[i:i + 32].hex(' ') for i in range(0, len(code), 32)))
        print('""")')
        return
    args = [a for a in sys.argv[1:] if a != '--no-version']
    ver = len(args) == len(sys.argv) - 1
    check = args[:1] == ['--check']
    if len(args) != 2:
        sys.exit('usage: pc110_lbapatch.py [--no-version] <in.bin> <out.bin> | --check <in.bin>')
    src = args[1] if check else args[0]
    b = bytearray(open(src, 'rb').read())
    if len(b) != 0x40000:
        if check:
            print('unknown: %s is not 256KB' % src)
            sys.exit(2)
        sys.exit('not patched: %s is not 256KB' % src)
    defs = [d for d in os.environ.get('LBA_DEFS', '').split(',') if d]
    if os.environ.get('LBA_SRC') or defs or 'LBA_OFF' in os.environ:
        code, sym = asm_at(os.environ.get('LBA_SRC', 'lba28.S'), FH_OFF, defs)      # assemble (needs GNU as)
    else:
        code, sym = FH_CODE, {'fh': FH_OFF}                             # the embedded binary
    assert sym['fh'] == FH_OFF, sym
    assert FH_OFF + len(code) <= AREA_END, 'code too large: %d bytes' % len(code)

    state, detail = lba_state(b, code)
    if check:
        print({'none': 'not patched', 'patched': 'patched', 'other-code': 'patched (other code: %s)' % detail,
               'unknown': 'unknown: ' + detail}[state])
        sys.exit({'none': 1, 'patched': 0, 'other-code': 0, 'unknown': 2}[state])
    dst = args[1]
    if state == 'patched':
        added = ver and bool(not ver_add(b)) and ver_rows(b) != ver_rows(bytearray(open(src, 'rb').read()))
        open(dst, 'wb').write(b)
        print('already patched %s -> %s%s' % (src, dst, ' (version row added)' if added else ''))
        return
    if state != 'none':
        sys.exit('not patched: ' + ('other LBA code already in (%s)' % detail if state == 'other-code' else detail))

    e000 = sum(b[0x20000:0x30000]) % 256
    low = sum(b[:0x20000]) % 256
    b[F000 + FH_OFF:F000 + FH_OFF + len(code)] = code
    why = ver_add(b) if ver else None
    b[PATCH_MAIN:PATCH_MAIN + 2] = FH_OFF.to_bytes(2, 'little')
    b[PATCH_CARD:PATCH_CARD + 2] = FH_OFF.to_bytes(2, 'little')
    b[0x3FFFF] = (-sum(b[F000:0x3FFFF])) & 0xFF
    assert sum(b[F000:]) % 256 == 0
    assert sum(b[0x20000:0x30000]) % 256 == e000 and sum(b[:0x20000]) % 256 == low
    open(dst, 'wb').write(b)
    print('patched %s -> %s%s' % (src, dst, ' (version row not written: %s)' % why if why else ''))


if __name__ == '__main__':
    main()
