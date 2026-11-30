"""Build a BIOS image with the INT 13h extensions (28-bit LBA) front handler.

usage: PATH=/d/msys64/ucrt64/bin:$PATH python tools/pc110_lbapatch.py <in.bin> <out.bin>
 - assembles tools/lba28.S at F000:FH_OFF (free area, 0xCC filled)
 - patches the two places that set the INT 13h vector so that they point to FH
     F000:D04C  (file 0x3D04C)  main driver   mov es:[4Ch], 0D2D7h
     F000:94C8  (file 0x394C8)  PCMCIA driver mov ax, 952Ah   (card registration)
 - re-balances the F000 checksum (0x3FFFF)
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
F000 = 0x30000
FH_OFF = int(os.environ.get('LBA_OFF', '0x300'), 0)
AREA_END = 0x1F00           # F000:0080-1EFF is the 0xCC filler
PATCH_MAIN = 0x3D04C        # imm16 = D2D7
PATCH_CARD = 0x394C8        # imm16 = 952A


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


def main():
    src, dst = sys.argv[1], sys.argv[2]
    b = bytearray(open(src, 'rb').read())
    assert len(b) == 0x40000
    defs = [d for d in os.environ.get('LBA_DEFS', '').split(',') if d]
    code, sym = asm_at(os.environ.get('LBA_SRC','lba28.S'), FH_OFF, defs)
    assert sym['fh'] == FH_OFF, sym
    assert FH_OFF + len(code) <= AREA_END, 'code too large: %d bytes' % len(code)
    assert all(x == 0xCC for x in b[F000 + FH_OFF:F000 + AREA_END]), 'F000 free area is not free'
    assert int.from_bytes(b[PATCH_MAIN:PATCH_MAIN + 2], 'little') == 0xD2D7, 'main driver vector site differs'
    assert int.from_bytes(b[PATCH_CARD:PATCH_CARD + 2], 'little') == 0x952A, 'PCMCIA driver vector site differs'
    b[F000 + FH_OFF:F000 + FH_OFF + len(code)] = code
    b[PATCH_MAIN:PATCH_MAIN + 2] = FH_OFF.to_bytes(2, 'little')
    b[PATCH_CARD:PATCH_CARD + 2] = FH_OFF.to_bytes(2, 'little')
    b[0x3FFFF] = (-sum(b[F000:0x3FFFF])) & 0xFF
    assert sum(b[F000:]) % 256 == 0
    open(dst, 'wb').write(b)
    print('FH at F000:%04X, %d bytes (area %d bytes); F000 sum ok; lower128 sum %d; E000 sum %d' % (
        FH_OFF, len(code), AREA_END - FH_OFF, sum(b[:0x20000]) % 256, sum(b[0x20000:0x30000]) % 256))
    for k, v in sorted(sym.items(), key=lambda kv: kv[1]):
        print('  %-14s F000:%04X' % (k, v))


if __name__ == '__main__':
    main()
