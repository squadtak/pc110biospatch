#!/usr/bin/env python3
"""Build a PC110 BIOS whose Easy-Setup Config screen is replaced by the planned Config tree (see
../DESIGN_TREE.md, ../LAYOUT_RULES.md): a UI-only mock-up with navigable sub menus and dialogs.

The pages are "virtual screens" (borrowed screen number HOST + mode code 0x60+page in [013Eh]); every page is a
small block of DS data (images/labels/hits/code stubs) that the hook (hook.S) copies into the DS region V3.
UI only: radio buttons / check boxes toggle on screen, nothing is written to CMOS yet.

usage: pc110_ps2menupatch.py <orig_bios.BIN> <out.BIN>
stand-alone: needs only Python (the code of the .S files is embedded in ASM_CACHE; GNU as is used only if it changes).
--check <in.bin> says whether the menu patch is in (exit 0 patched / 1 not patched / 2 unknown).
"""
import os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------- LZW codec of the Easy-Setup image (GIF style, 9-12 bits)
def lzw_dec(data):
    pos=0; out=bytearray()
    nbits=9; limit=0x200; nxt=0x102; table={}; prev=None
    bp=0  # bit pos
    def rd():
        nonlocal bp
        v=0
        for i in range(nbits):
            byte=data[(bp+i)>>3]
            v|=((byte>>((bp+i)&7))&1)<<i
        bp+=nbits
        return v
    def expand(c):
        s=bytearray()
        while c>0xff:
            p,ch=table[c]; s.append(ch); c=p
        s.append(c); s.reverse(); return bytes(s)
    while (bp+nbits)<=len(data)*8:
        c=rd()
        if c==0x101: break
        if c==0x100:
            nbits=9;limit=0x200;nxt=0x102;table={};prev=None
            continue
        if prev is None:
            out+=bytes([c]); prev=c; continue
        if c<nxt or c<=0xff:
            s=expand(c)
        else:
            s=expand(prev); s=s+s[:1]
        out+=s
        table[nxt]=(prev,s[0]); nxt+=1
        prev=c
        if nxt>=limit and nbits<12: nbits+=1; limit<<=1
    return bytes(out),bp


def lzw_enc(src):
    out=bytearray(); acc=0; nacc=0
    def put(code,nb):
        nonlocal acc,nacc
        acc|=code<<nacc; nacc+=nb
        while nacc>=8:
            out.append(acc&0xff); acc>>=8; nacc-=8
    nbits=9; limit=0x200
    put(0x100,nbits)
    d={}; nxt=0x102      # encoder dict
    dn=0x102             # decoder's nxt after processing codes
    first=True
    w=None
    def emit(c):
        nonlocal dn,nbits,limit,first
        put(c,nbits)
        if first: first=False
        else:
            dn+=1
            if dn>=limit and nbits<12: nbits+=1; limit<<=1
    def clear():
        nonlocal nbits,limit,d,nxt,dn,first
        put(0x100,nbits)
        nbits=9;limit=0x200;d={};nxt=0x102;dn=0x102;first=True
    for b in src:
        if w is None: w=b; continue
        k=(w,b)
        if k in d: w=d[k]; continue
        emit(w)
        d[k]=nxt; nxt+=1
        w=b
        if nxt>=4093: 
            emit(w); w=None; clear()
    if w is not None: emit(w)
    put(0x101,nbits)
    if nacc: out.append(acc&0xff)
    return bytes(out)


STUB_END = 0x2BF          # end of the self-extracting stub / start of the LZW stream
BLOB_ES = 0x3A000         # offset of our blob inside the decompressed image (RAM 8A00:0000)
BLOB_SEG = 0x8A00
RESTORE3 = 0x200          # blob offset of the far routine that puts the original V3 back
ENG_OFF = 0x240           # the CMOS engine (engine.S) in the blob
BIND_DIR_OFF = 0xC40      # directory of the page bindings (word per page) after the engine
FT = {'FT_COMMIT': 0, 'FT_SPIN': 4, 'FT_IRQ': 8, 'FT_PAR': 12, 'FT_PAR_COMMIT': 16, 'FT_DEFAULTS': 20,
      'FT_RESUME': 24, 'FT_ALARM_LOAD': 28, 'FT_ALARM_COMMIT': 32}   # far table (offset, segment) in P3
V1_OFF, V1_END = 0x933E, 0x9502   # overlay region 1 = exclusive resources of screen 20 (holds the shared jump code)
V3_OFF, V3_END = 0x81E8, 0x842E   # overlay region 3 = exclusive resources of screen 11 (the current virtual page)
V4_OFF, V4_END = 0x8C86, 0x8F16   # overlay region 4 = exclusive resources of screen 4 (page 0 = Config, 656 bytes)
P2_OFF, P2_END = 0x8F16, 0x8F68   # permanent area P2 = resources of screen 7 (nothing opens it): variables + always-resident code
P3_OFF, P3_END = 0x9614, 0x9662   # permanent area P3 = the original resources of the borrowed screen 24 (78 bytes): SEL
V6_OFF, V6_END = 0x8998, 0x8C84   # overlay region 6 = resources of screens 15 + 16 + 17 (shared pop-up frames; custom only for virtual pages)
V5_OFF, V5_END = 0x8F68, 0x9138   # overlay region 5 = exclusive resources of screens 7 + 5 (Parallel pop-up additions, 546 bytes)
HOST = 24                 # screen number borrowed for the pages
MODE_BASE = 0x60          # [013Eh] = MODE_BASE + page index
TBL_LEN = 39              # C(16) A(4) B(4) D(7) E(8)
DIR_LEN = 4 + TBL_LEN     # page directory entry: blob offset, length, table

# bitmaps
ICON = 0x6323
RADIO_OFF, RADIO_ON, CHECK_ON, CHECK_OFF = 0x3B5B, 0x3AD7, 0x3BDF, 0x3C63
OK_ICON, CANCEL_ICON = 0x2DE4, 0x2E58
UP, DOWN = 0x4D1D, 0x4DA1
DIG = [0x4F2D, 0x4F67, 0x4F9F, 0x4FD7, 0x500F, 0x5047, 0x507F, 0x50B7, 0x50EF, 0x5127]   # 16x32 digit bitmaps 0..9
IC = dict(memory=0x6383, board=0x6323, power=0x6203, display=0x4215, irq=0x44D5, kbm=0x43A5, serial=0x43ED,
          parallel=0x4471, pcmcia=0x6027, init=0x62C7,
          perf=0x4D1D, speed=0x4E25, sleep=0x4CB1, dispoff=0x4AED, resume=0x4BD5, lcd=0x609F, batt=0x3E03,
          fdd=0x5D23, ring=0x4A05, lid=0x48A9, screen=0x4215, vexp=0x4685, irqmap=0x44D5, dma=0x4A79, pad=0x46F5,
          typem=0x43A5, click=0x474D, disable=0x462D, resp=0x4CB1, head=0x4835,
          pc_en=0x6027, v3=0x6113, token=0x4685, ata=0x5E63, portmap=0x43ED, com=0x4A05, time=0x4CB1)


def w16(b, a): return b[a] | b[a + 1] << 8
def p16(b, a, v): b[a] = v & 255; b[a + 1] = v >> 8
def le(*v): return b''.join(struct.pack('<H', x) for x in v)
def rel(target, next_ip): return struct.pack('<H', (target - next_ip) & 0xFFFF)   # near displacement (mod 64K)


class Region:
    """A DS region whose contents are laid out by alloc()."""

    def __init__(self, off, end, orig):
        self.off, self.len, self.cur, self.chunks = off, end - off, 0, []
        self.orig = bytes(orig[off:end])

    def alloc(self, data):
        at = self.off + self.cur
        self.chunks.append((self.cur, data))
        self.cur += len(data)
        assert self.cur <= self.len, (hex(self.off), self.cur, self.len)
        return at

    def code(self, build):
        """build(at) -> bytes (position dependent); returns its address."""
        return self.alloc(build(self.off + self.cur))

    def ours(self):
        v = bytearray(self.orig)
        for o, d in self.chunks:
            v[o:o + len(d)] = d
        return bytes(v)

    def used(self):
        return self.ours()[:self.cur]


# ---------------------------------------------------------------- entry formats
def image(ptr, x, y, type_=5, mask=0x0F, scale=0x02, w=0x20, h=0x20, flags=0xC0):
    return le(ptr, x, y) + bytes([w, h, type_, mask, scale, flags])


def label_e(ptr, x, y, type_=6):
    return le(ptr, x, y) + bytes([type_, 0xC0])


def hit(x1, y1, x2, y2, h):
    return le(x1, y1, x2, y2, h)


def asm_at(src, addr, syms):
    """Machine code of tools/<src> for load address `addr` and symbol values `syms`: the embedded ASM_CACHE (assembled
    from the .S files), so this file is stand-alone.  A call that is not in the cache (changed source or parameters) is
    assembled for real (GNU as, needs the .S files next to this script); set PS2MENU_ASM=1 to always assemble."""
    if not os.environ.get('PS2MENU_ASM'):
        for e in ASM_CACHE:
            if e['src'] == src and e['addr'] == addr and e['defs'] == dict(syms):
                return e['code'], dict(e['syms'])
    return asm_real(src, addr, syms)


def asm_real(src, addr, syms):
    """Assemble tools/<src> (GNU as, 16-bit) to run at `addr`; returns (code bytes, {label: address}).
    (The binutils here have no x86 ELF linker: the PC-relative references to absolute ROM addresses come out of `as`
    as PC16 relocations against *ABS* whose data holds target + field offset; they are fixed up here.)"""
    with tempfile.TemporaryDirectory() as t:
        o, bn = os.path.join(t, 'a.o'), os.path.join(t, 'a.bin')
        subprocess.check_call(['as', '-o', o] + ['--defsym=%s=%d' % kv for kv in syms.items()] + [os.path.join(HERE, src)])
        subprocess.check_call(['objcopy', '-O', 'binary', '-j', '.text', o, bn])
        code = bytearray(open(bn, 'rb').read())
        for line in subprocess.check_output(['objdump', '-r', o]).decode().splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == 'R_X86_64_16' and parts[2] == '.text':
                off = int(parts[0], 16)
                p16(code, off, (w16(code, off) + addr) & 0xFFFF)
            if len(parts) >= 2 and parts[1] == 'R_X86_64_PC16':
                off = int(parts[0], 16)
                target = (w16(code, off) - off) & 0xFFFF
                p16(code, off, (target - (addr + off + 2)) & 0xFFFF)
        sym = {}
        for line in subprocess.check_output(['nm', o]).decode().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] in 'tT' and parts[2] != '.text':
                sym[parts[2]] = addr + int(parts[0], 16)
        return bytes(code), sym


# Pre-assembled code of the .S files (v1.S, p2.S, par.S, engine.S, hook.S) for the parameters of this build.  The
# `build_all` pass of v1.S appears twice with different RES_FIRST.  Regenerate: PS2MENU_ASM=1 and record asm_at().
ASM_CACHE = [
    dict(src='p2.S', addr=36638,
         defs={'HOST': 24, 'MODEVAR': 36630, 'MODE_BASE': 96, 'SEL': 38420},
         syms={'cur_idx': 36638, 'i1': 36650, 'i2': 36664, 'selhook': 36666, 'h3': 36680},
         code=bytes.fromhex("""
             a1 40 01 83 f8 01 75 04 31 db f8 c3 83 f8 18 75 09 8b 1e 16 8f 83 eb 60 f8 c3 f9 c3 e8 e1 ff 72
             09 31 c0 8a 87 14 96 e9 31 7d 31 c0 e9 2c 7d 90
         """)),
    dict(src='v1.S', addr=37698,
         defs={'ALARM': 36636, 'BLOB_SEG': 35328, 'CUR_IDX': 36638, 'FARTAB': 38454, 'FT_ALARM_COMMIT': 32, 'FT_ALARM_LOAD': 28, 'FT_COMMIT': 0, 'FT_DEFAULTS': 20, 'FT_IRQ': 8, 'FT_PAR': 12, 'FT_PAR_COMMIT': 16, 'FT_RESUME': 24, 'FT_SPIN': 4, 'HOST': 24, 'MODEVAR': 36630, 'MODE_BASE': 96, 'PARENT': 36632, 'PENDING': 36634, 'POWER_CODE': 97, 'RESTORE3': 512, 'RESUME_CODE': 102, 'RES_FIRST': 33256, 'SEL': 38420},
         syms={'common': 37698, 'c5': 37738, 'real': 37757, 'go': 37766, 'two': 37776, 'save_sel': 37790, 's3': 37804, 'popup_close': 37807, 'virt': 37827, 'open11': 37854, 'v1_fcall': 37880, 'fc1': 37901, 'v1_ok': 37902, 'alarm_open': 37919, 'ao0': 37948, 'ao1': 37980, 'ao9': 38025, 'alarm_exit': 38026, 'alarm_ok': 38044, 'ak1': 38058, 'ak2': 38081, 'alarm_cancel': 38093, 'ac9': 38103, 'par_ok': 38105, 'init_ok': 38113, 'v1_fcall_quiet': 38119},
         code=bytes.fromhex("""
             50 e8 58 00 b8 01 00 e8 7f 2c b8 00 00 e8 0b 24 58 a9 00 80 74 12 25 ff 7f 83 f8 60 72 0a 89 c3
             83 eb 60 c6 87 14 96 00 83 f8 60 72 0e a3 16 8f a3 3e 01 c7 06 40 01 18 00 eb 09 c7 06 3e 01 18
             00 a3 40 01 83 3e 1a 8f 00 75 03 e9 cc 2d e8 c9 2d a1 1a 8f c7 06 1a 8f 00 00 eb a4 50 53 e8 7b
             fb 72 07 a0 44 01 88 87 14 96 5b 58 c3 a1 18 8f 85 c0 75 0d c7 06 3e 01 01 00 c7 06 40 01 01 00
             c3 a3 16 8f c7 06 18 8f 00 00 c7 06 3e 01 60 00 c7 06 40 01 18 00 83 c4 04 e9 7e 2d 50 e8 bc ff
             58 9a 00 02 00 8a a3 18 8f c7 06 40 01 0b 00 e8 26 7e e8 ea 7f c3 50 b8 01 00 e8 cc 2b 58 ff 9c
             36 96 85 c9 74 05 51 53 e8 11 15 c3 52 be 00 00 e8 e3 ff e8 22 99 e8 50 99 58 e9 23 ff f6 06 ff
             81 04 75 63 b8 01 00 e8 9f 2b b8 00 00 e8 2b 23 ff 1e 52 96 bb b4 14 b9 06 00 53 51 8b 07 8b 4f
             06 8b 5f 08 e8 bf 2a 59 5b 83 c3 0b e2 ec e8 0a 81 e8 69 84 bb a4 85 b9 04 00 80 4f 0b 10 83 c3
             0c e2 f7 c7 06 42 01 00 00 c7 06 44 01 00 00 e8 83 81 c7 06 1c 8f 01 00 c7 06 46 01 00 00 c7 06
             40 01 02 00 e9 d3 2c c3 c7 06 1c 8f 00 00 c7 06 1a 8f 66 00 b8 61 00 e9 a6 fe 83 3e 1c 8f 00 75
             07 b8 01 00 e8 22 2b c3 83 c4 02 b8 01 00 e8 18 2b e8 47 84 e8 d2 83 83 f8 ff 75 03 e9 1b 83 ff
             1e 56 96 e8 72 98 e8 a0 98 eb bd 83 3e 1c 8f 00 75 03 e9 8d 6e eb b1 e8 4e 7d be 10 00 eb 06 e8
             46 7d be 14 00 ff 9c 36 96 e8 4c 98 e8 7a 98 c3
         """)),
    dict(src='v1.S', addr=37698,
         defs={'ALARM': 36636, 'BLOB_SEG': 35328, 'CUR_IDX': 36638, 'FARTAB': 38454, 'FT_ALARM_COMMIT': 32, 'FT_ALARM_LOAD': 28, 'FT_COMMIT': 0, 'FT_DEFAULTS': 20, 'FT_IRQ': 8, 'FT_PAR': 12, 'FT_PAR_COMMIT': 16, 'FT_RESUME': 24, 'FT_SPIN': 4, 'HOST': 24, 'MODEVAR': 36630, 'MODE_BASE': 96, 'PARENT': 36632, 'PENDING': 36634, 'POWER_CODE': 97, 'RESTORE3': 512, 'RESUME_CODE': 102, 'RES_FIRST': 33288, 'SEL': 38420},
         syms={'common': 37698, 'c5': 37738, 'real': 37757, 'go': 37766, 'two': 37776, 'save_sel': 37790, 's3': 37804, 'popup_close': 37807, 'virt': 37827, 'open11': 37854, 'v1_fcall': 37880, 'fc1': 37901, 'v1_ok': 37902, 'alarm_open': 37919, 'ao0': 37948, 'ao1': 37980, 'ao9': 38025, 'alarm_exit': 38026, 'alarm_ok': 38044, 'ak1': 38058, 'ak2': 38081, 'alarm_cancel': 38093, 'ac9': 38103, 'par_ok': 38105, 'init_ok': 38113, 'v1_fcall_quiet': 38119},
         code=bytes.fromhex("""
             50 e8 58 00 b8 01 00 e8 7f 2c b8 00 00 e8 0b 24 58 a9 00 80 74 12 25 ff 7f 83 f8 60 72 0a 89 c3
             83 eb 60 c6 87 14 96 00 83 f8 60 72 0e a3 16 8f a3 3e 01 c7 06 40 01 18 00 eb 09 c7 06 3e 01 18
             00 a3 40 01 83 3e 1a 8f 00 75 03 e9 cc 2d e8 c9 2d a1 1a 8f c7 06 1a 8f 00 00 eb a4 50 53 e8 7b
             fb 72 07 a0 44 01 88 87 14 96 5b 58 c3 a1 18 8f 85 c0 75 0d c7 06 3e 01 01 00 c7 06 40 01 01 00
             c3 a3 16 8f c7 06 18 8f 00 00 c7 06 3e 01 60 00 c7 06 40 01 18 00 83 c4 04 e9 7e 2d 50 e8 bc ff
             58 9a 00 02 00 8a a3 18 8f c7 06 40 01 0b 00 e8 26 7e e8 ea 7f c3 50 b8 01 00 e8 cc 2b 58 ff 9c
             36 96 85 c9 74 05 51 53 e8 11 15 c3 52 be 00 00 e8 e3 ff e8 22 99 e8 50 99 58 e9 23 ff f6 06 1f
             82 04 75 63 b8 01 00 e8 9f 2b b8 00 00 e8 2b 23 ff 1e 52 96 bb b4 14 b9 06 00 53 51 8b 07 8b 4f
             06 8b 5f 08 e8 bf 2a 59 5b 83 c3 0b e2 ec e8 0a 81 e8 69 84 bb a4 85 b9 04 00 80 4f 0b 10 83 c3
             0c e2 f7 c7 06 42 01 00 00 c7 06 44 01 00 00 e8 83 81 c7 06 1c 8f 01 00 c7 06 46 01 00 00 c7 06
             40 01 02 00 e9 d3 2c c3 c7 06 1c 8f 00 00 c7 06 1a 8f 66 00 b8 61 00 e9 a6 fe 83 3e 1c 8f 00 75
             07 b8 01 00 e8 22 2b c3 83 c4 02 b8 01 00 e8 18 2b e8 47 84 e8 d2 83 83 f8 ff 75 03 e9 1b 83 ff
             1e 56 96 e8 72 98 e8 a0 98 eb bd 83 3e 1c 8f 00 75 03 e9 8d 6e eb b1 e8 4e 7d be 10 00 eb 06 e8
             46 7d be 14 00 ff 9c 36 96 e8 4c 98 e8 7a 98 c3
         """)),
    dict(src='engine.S', addr=576,
         defs={'BIND_DIR': 3136, 'DIG0': 20269, 'DIG1': 20327, 'DIG2': 20383, 'DIG3': 20439, 'DIG4': 20495, 'DIG5': 20551, 'DIG6': 20607, 'DIG7': 20663, 'DIG8': 20719, 'DIG9': 20775, 'IDX_IRQMAP': 16, 'IDX_RESUME': 6, 'IRQ_FIRST': 33416, 'MODEVAR': 36630, 'MODE_BASE': 96, 'PAR_IMG': 32974, 'RES_FIRST': 33288},
         syms={'f_e_commit': 576, 'f_e_spin': 605, 'f_e_irq': 634, 'f_e_par': 663, 'f_e_par_commit': 692, 'f_e_defaults': 721, 'f_e_resume': 750, 'f_e_alarm_load': 779, 'f_e_alarm_commit': 808, 'smi': 837, 'rd8': 846, 'rd8_a': 856, 'rd8_b': 858, 'rd8_ext': 862, 'rd8_c': 870, 'rd8_d': 872, 'wr8': 876, 'w8_a': 895, 'w8_b': 897, 'w8_c': 903, 'w8_d': 905, 'w8_ext': 908, 'w8_commit': 918, 'w8_end': 928, 'rmw': 933, 'rmw1': 962, 'digval': 966, 'dv1': 973, 'dv2': 988, 'digptr': 993, 'setnum': 1005, 'getnum': 1043, 'recs': 1067, 'recs1': 1084, 'skiprec': 1086, 'sk1': 1105, 'sk2': 1116, 'sk3': 1121, 'sk4': 1126, 'findrec': 1131, 'fr1': 1139, 'fr2': 1152, 'fr8': 1157, 'fr9': 1158, 'eng_init': 1160, 'in_walk': 1171, 'in_slave': 1191, 'in_radio': 1196, 'in_r1': 1218, 'in_r3': 1229, 'in_r4': 1231, 'in_r5': 1233, 'in_r6': 1243, 'in_check': 1258, 'in_c1': 1287, 'in_spin': 1292, 'in_s1': 1314, 'in_s2': 1322, 'in_special': 1328, 'in_sp1': 1338, 'in_sp2': 1345, 'e_commit': 1347, 'cm0': 1364, 'cm1': 1374, 'cm_walk': 1381, 'cm_radio': 1405, 'cm_r1': 1420, 'cm_r2': 1437, 'cm_pm': 1454, 'cm_smm': 1461, 'cm_r3': 1490, 'cm_check': 1503, 'cm_c0': 1532, 'cm_slave': 1567, 'cm_c1': 1576, 'cm_c2': 1587, 'cm_spin': 1597, 'cm_s1': 1617, 'cm_done': 1627, 'e_spin': 1631, 'sp_wrap_lo': 1678, 'sp_dn': 1682, 'sp_wrap_hi': 1690, 'sp_set': 1692, 'sp_none': 1701, 'irq_setcol': 1704, 'isc1': 1725, 'isc2': 1735, 'irq_selrow': 1757, 'isr1': 1774, 'isr2': 1792, 'irq_gray': 1797, 'ig1': 1803, 'ig2': 1814, 'ig3': 1841, 'ig4': 1851, 'irq_load': 1869, 'il1': 1872, 'il2': 1893, 'irq_commit': 1909, 'ic1': 1912, 'ic2': 1935, 'e_irq': 1950, 'irq_none': 1994, 'resume_load': 1997, 'rl00': 2022, 'rl0': 2026, 'rl1': 2042, 'e_resume': 2049, 'rt1': 2064, 'resume_commit': 2090, 'rc_on1': 2124, 'rc_off': 2197, 'rc_clr': 2207, 'rc_done': 2210, 'gset': 2212, 'gs1': 2222, 'par_gray': 2233, 'eng_par_load': 2267, 'pl_ecp': 2310, 'pl_epp': 2319, 'pl_g': 2326, 'e_par': 2331, 'ep1': 2345, 'ep2': 2377, 'ep9': 2384, 'e_par_commit': 2406, 'epc2': 2426, 'epc1': 2433, 'e_defaults': 2436, 'e_alarm_load': 2463, 'ald0': 2482, 'al1': 2507, 'al2': 2521, 'al3': 2530, 'al_bad': 2545, 'al4': 2550, 'e_alarm_commit': 2567, 'tobcd': 2617, 'alarm_set': 2625, 'alarm_clear': 2801, 'curpage': 2848, 'state': 2849, 'par_act': 2850, 'res_keep': 2851, 'res_valid': 2852, 'arg': 2853, 'a_year': 2855, 'a_mon': 2857, 'a_day': 2858, 'a_hour': 2859, 'a_min': 2860, 'a_sec': 2861, 'b_cen': 2862, 'b_yy': 2863, 'b_mon': 2864, 'b_day': 2865, 'b_hour': 2866, 'b_min': 2867, 'b_sec': 2868, 'digtab': 2869},
         code=bytes.fromhex("""
             9c 1e 06 56 57 52 55 0e 1f a3 25 0b ba 00 50 8e c2 fc e8 ee 02 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06
             56 57 52 55 0e 1f a3 25 0b ba 00 50 8e c2 fc e8 ed 03 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52
             55 0e 1f a3 25 0b ba 00 50 8e c2 fc e8 0f 05 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52 55 0e 1f
             a3 25 0b ba 00 50 8e c2 fc e8 6f 06 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52 55 0e 1f a3 25 0b
             ba 00 50 8e c2 fc e8 9d 06 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52 55 0e 1f a3 25 0b ba 00 50
             8e c2 fc e8 9e 06 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52 55 0e 1f a3 25 0b ba 00 50 8e c2 fc
             e8 fe 04 5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52 55 0e 1f a3 25 0b ba 00 50 8e c2 fc e8 7f 06
             5d 5a 5f 5e 07 1f 9d cb 9c 1e 06 56 57 52 55 0e 1f a3 25 0b ba 00 50 8e c2 fc e8 ca 06 5d 5a 5f
             5e 07 1f 9d cb b8 80 53 9a 02 00 23 5f c3 3c 80 73 0c 9c fa e6 70 eb 00 eb 00 e4 71 9d c3 24 7f
             9c fa e6 74 eb 00 eb 00 e4 76 9d c3 50 53 51 52 89 c2 80 fa 80 73 15 9c fa 88 d0 e6 70 eb 00 eb
             00 88 f0 e6 71 eb 00 eb 00 9d eb 14 88 d5 88 f1 bb 01 83 e8 af ff 88 d5 88 f1 bb 02 83 e8 a5 ff
             5a 59 5b 58 c3 50 51 52 88 c2 e8 a1 ff 88 c1 88 d8 f6 d0 20 c8 08 f8 38 c8 74 07 88 c4 88 d0 e8
             aa ff 5a 59 58 c3 51 56 be 35 0b 31 c9 3b 04 74 0b 83 c6 02 41 83 f9 0a 72 f3 31 c9 88 c8 5e 59
             c3 53 0f b6 d8 d1 e3 8b 87 35 0b 5b c3 50 51 30 e4 b1 0a f6 f1 88 e1 e8 e7 ff 26 89 05 26 80 4d
             0b 01 88 c8 e8 da ff 26 89 45 0c 26 80 4d 17 01 59 58 c3 51 26 8b 05 e8 ac ff b1 0a f6 e1 88 c1
             26 8b 45 0c e8 9f ff 00 c8 59 c3 0f b6 1e 20 0b d1 e3 8b b7 40 0c 85 f6 75 02 f9 c3 f8 c3 ac 3c
             01 74 0e 3c 02 74 15 3c 03 74 16 3c 04 74 17 f9 c3 0f b6 44 02 83 c6 05 01 c6 f8 c3 83 c6 05 f8
             c3 83 c6 03 f8 c3 83 c6 06 f8 c3 50 88 c4 e8 ba ff 72 13 80 3c 00 74 0d 38 24 75 04 46 f8 eb 06
             e8 bb ff 73 ee f9 58 c3 60 a2 20 0b e8 9c ff 0f 82 9d 00 ac 3c 01 74 14 3c 02 74 4e 3c 03 74 07
             3c 04 74 68 e9 89 00 83 c6 03 eb e7 ac 88 c2 ac 88 c6 0f b6 0c 46 ad 89 c7 88 d0 e8 90 fe 20 f0
             31 db 39 cb 73 07 3a 00 74 05 43 eb f5 31 db 31 d2 b8 5b 3b 39 da 75 03 b8 d7 3a 26 89 05 83 c7
             0c 42 39 ca 72 eb 01 ce eb a9 ac 88 c2 ac 88 c6 ac 88 c3 ad 89 c7 88 d0 e8 53 fe 20 f0 38 d8 b8
             63 3c 75 03 b8 df 3b 26 89 05 eb 87 ac 88 c2 ac ac 88 c6 ad 89 c7 ac 88 d0 e8 32 fe a8 80 74 02
             30 c0 24 7f 38 f0 76 02 88 f0 e8 c0 fe e9 63 ff a0 20 0b 3c 10 75 03 e8 13 02 3c 06 75 03 e8 8c
             02 61 c3 60 a0 25 0b a2 20 0b 3c 10 75 06 e8 24 02 e9 07 01 3c 06 75 06 e8 cf 02 e9 fd 00 e8 ca
             fe 0f 82 f6 00 ac 3c 01 74 13 3c 02 74 71 3c 03 0f 84 ab 00 3c 04 0f 84 c3 00 e9 de 00 ac 88 c2
             ac 88 c6 0f b6 0c 46 ad 89 c7 31 db 26 81 3d d7 3a 74 0a 83 c7 0c 43 39 cb 72 f1 31 db 80 fa 72
             74 0c 80 fa 70 75 2b 51 b6 01 88 d9 eb 07 51 b6 0a b1 02 28 d9 88 0e 21 0b 88 f5 bb 01 86 e8 84
             fd 88 f5 8a 0e 21 0b bb 02 83 e8 78 fd 59 01 ce eb 93 8a 38 88 f3 88 d0 e8 ca fd 01 ce eb 86 ac
             88 c2 ac 88 c6 ac 88 c3 ad 89 c7 c6 06 21 0b 00 26 81 3d df 3b 75 05 c6 06 21 0b 01 80 fa 72 75
             27 b5 02 8a 0e 21 0b bb 01 88 e8 38 fd b5 02 8a 0e 21 0b bb 02 83 e8 2c fd 83 c6 04 e9 46 ff ac
             88 c2 ac 88 c6 ac 88 c3 88 df 80 3e 21 0b 00 75 02 30 f7 88 f3 88 d0 e8 6b fd e9 28 ff ac 88 c2
             ac ac ad 89 c7 ac e8 ca fd 88 c7 84 ff 75 02 b7 80 b3 ff 88 d0 e8 4d fd e9 0a ff 61 31 c9 c3 26
             8b 1e 16 8f 83 eb 60 88 1e 20 0b b0 04 e8 fb fd 72 33 ac ac 88 c2 ac 88 c6 ad 89 c7 e8 94 fd 83
             3e 25 0b 01 75 0c 38 f0 73 04 fe c0 eb 0e 88 d0 eb 0a 38 d0 76 04 fe c8 eb 02 88 f0 e8 4e fd 89
             fb b9 02 00 c3 31 c9 c3 50 53 51 52 88 e6 0f b6 d8 b0 24 f6 e3 89 c3 81 c3 88 82 31 c9 b8 5b 3b
             38 f1 75 03 b8 d7 3a 26 89 07 26 80 4f 0b 01 83 c3 0c 41 83 f9 03 72 e5 5a 59 5b 58 c3 53 51 0f
             b6 d8 b0 24 f6 e3 89 c3 81 c3 88 82 31 c9 26 81 3f d7 3a 74 0b 83 c3 0c 41 83 f9 03 72 f0 31 c9
             88 c8 59 5b c3 50 53 51 52 31 d2 b0 01 28 d0 e8 cb ff 88 c6 31 c9 88 c8 d0 e0 00 d0 b3 0c f6 e3
             89 c3 81 c3 d0 82 38 ce 75 07 26 80 4f 0b 05 eb 0a 26 80 67 0b fb 26 80 4f 0b 01 41 83 f9 02 72
             d5 fe c2 80 fa 02 72 c3 5a 59 5b 58 c3 60 31 c9 b0 95 00 c8 e8 f7 fb b4 02 a8 80 74 08 b4 01 a8
             40 74 02 b4 00 88 c8 e8 3e ff 41 83 f9 02 72 e0 e8 92 ff 61 c3 60 31 c9 88 c8 e8 60 ff b3 c0 b7
             c0 3c 00 74 0a b7 80 3c 01 74 04 b3 80 b7 00 b0 95 00 c8 e8 0f fc 41 83 f9 02 72 dc 61 c3 a1 25
             0b b3 0c f6 e3 89 c3 81 c3 d0 82 26 f6 47 0b 04 75 18 a1 25 0b 89 c2 24 01 d1 ea 88 d4 e8 e8 fe
             e8 42 ff bb 88 82 b9 0c 00 c3 31 c9 c3 80 3e 24 0b 00 74 16 c6 06 24 0b 00 b8 63 3c 80 3e 23 0b
             00 74 03 b8 df 3b 26 a3 08 82 26 81 3e 08 82 df 3b 75 07 26 80 26 1f 82 fb c3 26 80 0e 1f 82 04
             c3 b8 df 3b 26 81 3e 08 82 df 3b 75 03 b8 63 3c 26 a3 08 82 26 80 0e 13 82 01 26 80 0e 1f 82 01
             e8 aa ff bb 08 82 b9 02 00 c3 60 b0 a1 e8 1e fb 88 c2 b0 63 e8 17 fb 88 c6 26 81 3e 08 82 df 3b
             75 53 f6 c2 04 75 05 f6 c6 80 74 56 80 e6 7f 80 fe 01 72 4e 80 fe 0c 77 49 b0 62 e8 f0 fa 30 e4
             05 6c 07 a3 27 0b b0 63 e8 e3 fa 24 7f a2 29 0b b0 64 e8 d9 fa a2 2a 0b b0 65 e8 d1 fa a2 2b 0b
             b0 66 e8 c9 fa a2 2c 0b b0 67 e8 c1 fa a2 2d 0b e8 ae 01 eb 0d f6 c2 04 74 05 f6 c6 80 75 03 e8
             4f 02 61 c3 84 c0 74 06 26 80 4f 0b 05 c3 26 80 67 0b fb 26 80 4f 0b 01 c3 a0 22 0b bb 22 81 e8
             e2 ff bb 2e 81 e8 dc ff b0 01 32 06 22 0b bb 6a 81 e8 d0 ff bb 76 81 e8 ca ff c3 60 b0 94 e8 6d
             fa c0 e8 02 24 03 c6 06 22 0b 01 26 c7 06 ce 80 5b 3b 26 c7 06 a6 81 5b 3b 3c 03 74 12 3c 02 74
             05 c6 06 22 0b 00 26 c7 06 ce 80 d7 3a eb 07 26 c7 06 a6 81 d7 3a e8 a0 ff 61 c3 a1 25 0b 3c 00
             75 07 c6 06 22 0b 00 eb 27 c6 06 22 0b 01 26 c7 06 ce 80 5b 3b 26 c7 06 a6 81 5b 3b 3c 02 75 09
             26 c7 06 ce 80 d7 3a eb 07 26 c7 06 a6 81 d7 3a 26 80 0e d9 80 01 26 80 0e b1 81 01 e8 5a ff bb
             ce 80 b9 13 00 c3 80 3e 22 0b 00 74 14 b7 08 26 81 3e ce 80 d7 3a 74 02 b7 0c b3 0c b0 94 e8 24
             fa 31 c9 c3 bb ff 0c b0 d8 e8 19 fa bb ff 80 b0 d9 e8 11 fa bb ff 80 b0 dc e8 09 fa 31 c9 c3 c6
             06 23 0b 00 26 81 3e 08 82 df 3b 75 05 c6 06 23 0b 01 c6 06 24 0b 01 b0 63 e8 92 f9 24 7f 3c 01
             72 2f 3c 0c 77 2b be b4 14 31 c9 b0 62 00 c8 e8 7c f9 80 f9 01 75 02 24 7f 30 e4 84 c9 75 03 05
             6c 07 26 89 04 83 c6 0b 41 83 f9 06 72 dd 31 c9 c3 be b4 14 31 c9 26 c7 04 ff ff 83 c6 0b 41 83
             f9 06 72 f2 31 c9 c3 be b4 14 26 8b 04 a3 27 0b 26 8a 44 0b a2 29 0b 26 8a 44 16 a2 2a 0b 26 8a
             44 21 a2 2b 0b 26 8a 44 2c a2 2c 0b 26 8a 44 37 a2 2d 0b e8 0b 00 31 c9 c3 d4 0a c0 e4 04 08 e0
             c3 60 a1 27 0b b1 64 f6 f1 88 e3 e8 eb ff a2 2e 0b 88 d8 e8 e3 ff a2 2f 0b a0 29 0b e8 da ff a2
             30 0b a0 2a 0b e8 d1 ff a2 31 0b a0 2b 0b e8 c8 ff a2 32 0b a0 2c 0b e8 bf ff a2 33 0b a0 2d 0b
             e8 b6 ff a2 34 0b 0f b6 36 2e 0b 0f b6 3e 2f 0b 8a 2e 30 0b 8a 0e 31 0b bb 12 0b e8 a7 f8 0f b6
             36 34 0b 0f b6 3e 2f 0b 8a 2e 32 0b 8a 0e 33 0b bb 12 09 e8 8f f8 b5 02 8a 0e 33 0b bb 12 06 e8
             83 f8 b5 02 8a 0e 33 0b bb 02 07 e8 77 f8 b5 02 8a 0e 33 0b bb 02 83 e8 6b f8 b5 0a 8a 0e 33 0b
             bb 00 86 e8 5f f8 b9 01 0a bb 01 86 e8 56 f8 61 c3 60 31 c9 31 f6 bb 26 06 e8 49 f8 31 c9 bb 00
             07 e8 41 f8 31 c9 bb 02 83 e8 39 f8 b9 00 0a bb 00 86 e8 30 f8 b9 01 0a bb 01 86 e8 27 f8 61 c3
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 2d 4f 67 4f 9f 4f d7 4f 0f 50 47
             50 7f 50 b7 50 ef 50 27 51 90 90 90 90 90 90 90
         """)),
    dict(src='par.S', addr=36712,
         defs={'FT_ALARM_COMMIT': 32, 'FT_ALARM_LOAD': 28, 'FT_COMMIT': 0, 'FT_DEFAULTS': 20, 'FT_IRQ': 8, 'FT_PAR': 12, 'FT_PAR_COMMIT': 16, 'FT_RESUME': 24, 'FT_SPIN': 4, 'R_ECP': 32974, 'R_EPP': 33190, 'V1_FCALL': 37880},
         syms={'h_ecp': 36712, 'h_epp': 36721, 'h_bi': 36730, 'h_uni': 36741},
         code=bytes.fromhex("""
             b8 02 00 be 0c 00 e9 87 04 b8 03 00 be 0c 00 e9 7e 04 e8 28 81 31 c0 be 0c 00 e9 73 04 e8 40 81
             31 c0 be 0c 00 e9 68 04 90 90 90 90 90 90 90 90
         """)),
    dict(src='hook.S', addr=0,
         defs={'ALARM': 36636, 'A_HOST': 41004, 'BACKUP4': 7181, 'B_HOST': 41146, 'C_HOST': 41576, 'DIR': 7837, 'DIR_LEN': 43, 'D_HOST': 40438, 'ENG_INIT': 1160, 'ENG_PAR_LOAD': 2267, 'E_HOST': 40818, 'HOST': 24, 'MODEVAR': 36630, 'MODE_BASE': 96, 'MODE_LAST': 127, 'ORIG1': 3232, 'ORIG3': 6560, 'ORIG5': 4136, 'ORIG6': 5064, 'ORIG_TBL': 7142, 'OURS1': 3684, 'OURS5': 4600, 'OURS6': 5812, 'RESTORE3': 512, 'SEL': 38420, 'SEL_LEN': 34, 'V1_LEN': 452, 'V1_OFF': 37694, 'V3_LEN': 582, 'V3_OFF': 33256, 'V4_LEN': 656, 'V4_OFF': 35974, 'V5_LEN': 464, 'V5_OFF': 36712, 'V6_LEN': 748, 'V6_OFF': 35224},
         syms={'hook': 0, 'n0': 59, 'w1': 68, 'nosel': 120, 'w6': 128, 'w5': 167, 'nopar': 205, 'w4': 237, 'n4': 239, 'v4back': 288, 'v4copy': 294, 'v4done': 299, 'n3': 310, 'v3copy': 344, 'v3done': 361, 't7': 387, 'done': 427, 'owner1': 438, 'owner3': 439, 'owner4': 440, 'owner5': 441, 'owner6': 442, 'restore3': 512},
         code=bytes.fromhex("""
             9c 50 53 51 52 56 57 55 1e 06 c7 06 42 01 ff 00 c7 06 44 01 00 00 8b 16 40 01 0e 1f b8 00 50 8e
             c0 26 8b 1e 16 8f fc 31 ed 83 fa 18 75 0d 83 fb 60 72 08 83 fb 7f 77 03 bd 01 00 b1 01 83 fa 14
             75 02 30 c9 38 0e b6 01 74 18 88 0e b6 01 be a0 0c 84 c9 74 03 be 64 0e bf 3e 93 51 b9 c4 01 f3
             a4 59 83 fa 00 75 11 bf 14 96 b9 22 00 30 c0 f3 aa 26 c7 06 1c 8f 00 00 30 c9 85 ed 74 02 b1 01
             38 0e ba 01 74 18 88 0e ba 01 be c8 13 84 c9 74 03 be b4 16 bf 98 89 51 b9 ec 02 f3 a4 59 30 c9
             83 fa 0a 75 02 b1 01 38 0e b9 01 74 18 88 0e b9 01 be 28 10 84 c9 74 03 be f8 11 bf 68 8f 51 b9
             d0 01 f3 a4 59 83 fa 0a 75 03 e8 0e 08 30 c9 83 fa 01 74 19 83 fa 08 74 14 83 fa 09 74 0f 83 fa
             0a 74 0a 83 fa 0c 74 05 83 fa 0d 75 02 b1 01 3a 0e b8 01 74 36 88 0e b8 01 84 c9 74 23 b8 00 50
             8e d8 0e 07 be 86 8c bf 0d 1c b9 90 02 f3 a4 0e 1f b8 00 50 8e c0 be 9d 1e 8b 4c 02 8b 34 eb 06
             be 0d 1c b9 90 02 bf 86 8c f3 a4 31 c0 85 ed 74 05 89 d8 83 e8 5f 3a 06 b7 01 74 2d a2 b7 01 be
             a0 19 b9 46 02 84 c0 74 0f 48 b1 2b f6 e1 05 9d 1e 89 c6 8b 4c 02 8b 34 bf e8 81 f3 a4 a0 b7 01
             84 c0 74 05 fe c8 e8 1f 03 83 fa 18 75 3d be e6 1b 85 ed 74 0e 89 d8 83 e8 60 b1 2b f6 e1 05 a1
             1e 89 c6 bf 68 a2 b9 10 00 f3 a4 bf 2c a0 b9 04 00 f3 a4 bf ba a0 b9 04 00 f3 a4 bf f6 9d b9 07
             00 f3 a4 bf 72 9f b9 08 00 f3 a4 07 1f 5d 5f 5e 5a 59 5b 58 9d cb 00 00 00 00 00 00 00 00 00 00
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
             9c 50 51 56 57 1e 06 0e 1f b8 00 50 8e c0 fc be a0 19 bf e8 81 b9 46 02 f3 a4 c6 06 b7 01 00 07
             1f 5f 5e 59 58 9d cb 90 90 90 90 90 90 90 90 90
         """)),
]


def goto_screen(n, set_13e=None):
    """Near code like the Config icon handler of the original (used by the Config -> Custom icon)."""
    def build(at):
        c = bytearray(b'\xb8\x01\x00')
        c += b'\xe8' + rel(0xBFCB, at + len(c) + 3)
        c += b'\xb8\x00\x00'
        c += b'\xe8' + rel(0xB75D, at + len(c) + 3)
        if set_13e is not None:
            c += b'\xc7\x06\x3e\x01' + le(set_13e)
        c += b'\xc7\x06\x40\x01' + le(n)
        c += b'\xe9' + rel(0xC15C, at + len(c) + 3)
        return bytes(c)
    return build


# ---------------------------------------------------------------- page specs (UI mock-up of the Config tree)
# (name, kind, parent, ...):  grid -> [(icon, label, target)]; targets: page name, int = real Easy-Setup screen,
# ('h', addr) = original handler.  The first page ('config') is the real Config screen (screen 1).
#   radio -> icon, [labels], on   check -> icon, [label], on   spin -> icon, value, unit   resume/time -> icon
CFG_SCREEN = 1
SPEC = [
    ('config', 'grid', None, [('memory', 'Memory', ('h', 0x0CE6)), ('board', 'SystemBoard', ('h', 0x10F9)), ('power', 'Power', 'power'),
                              ('display', 'Display', 'display'), ('irq', 'IRQ/DMA/IOAddr', 'irq'),
                              ('kbm', 'Keyboard/Mouse', 'kbm'), ('serial', 'Serial', 'serial'),
                              ('parallel', 'Parallel', ('h', 0x0FF4)), ('pcmcia', 'PCMCIA', 'pcmcia'),
                              ('init', 'Initialize', ('h', 0x1193))]),
    ('power', 'grid', 'config', [('perf', 'Performance', 'perf'), ('speed', 'CPU Speed', 'speed'),
                                 ('sleep', 'Sleep Timer', 'sleep'), ('dispoff', 'Display Off', 'dispoff'),
                                 ('resume', 'Auto WakeUp', 'resume'), ('lcd', 'Status LCD', 'lcd'),
                                 ('batt', 'Battery Type', 'batt'), ('fdd', 'FDD Power', 'fdd'),
                                 ('ring', 'Ring Resume', 'ring')]),
    ('perf', 'radio', 'power', 'perf', ['High', 'Medium', 'Low'], 1),
    ('speed', 'radio', 'power', 'speed', ['Fast', 'Medium', 'Slow', 'Default'], 1),
    ('sleep', 'spin', 'power', 'sleep', '30', 'minutes'),
    ('dispoff', 'spin', 'power', 'dispoff', '10', 'minutes'),
    ('resume', 'resume', 'power', 'resume'),
    ('lcd', 'radio', 'power', 'lcd', ['Auto', 'Time', 'Battery'], 0),
    ('batt', 'radio', 'power', 'batt', ['Standard', 'Other'], 0),
    ('fdd', 'check', 'power', 'fdd', ['Enable'], 0),
    ('ring', 'check', 'power', 'ring', ['Enable'], 0),
    ('display', 'grid', 'config', [('lid', 'Lid Close', 'lid'), ('screen', 'Screen', 'screen'),
                                   ('vexp', 'Vertical Exp.', 'vexp')]),
    ('lid', 'check', 'display', 'lid', ['Enable'], 0),
    ('screen', 'radio', 'display', 'screen', ['Internal', 'External'], 0),
    ('vexp', 'check', 'display', 'vexp', ['Enable'], 0),
    ('irq', 'grid', 'config', [('irqmap', 'IRQ Mapping', 'irqmap'), ('dma', 'Audio DMA', 'dma'),
                               ('pad', 'MemoPad Addr', 'pad')]),
    ('irqmap', 'irqpop', 'irq', 'irqmap'),
    ('dma', 'radio', 'irq', 'dma', ['1', '3'], 0),
    ('pad', 'radio', 'irq', 'pad', ['15E0', '25E0', '35E0'], 0),
    ('kbm', 'grid', 'config', [('typem', 'TypeMatic', 'typem'), ('click', 'Click Sound', 'click'),
                               ('disable', 'Disable', 'disable'), ('resp', 'Response', 'resp'),
                               ('head', 'Pointing Head', 'head')]),
    ('typem', 'radio', 'kbm', 'typem', ['Normal', 'Fast'], 0),
    ('click', 'check', 'kbm', 'click', ['Enable'], 1),
    ('disable', 'radio', 'kbm', 'disable', ['Auto', 'Both'], 0),
    ('resp', 'radio', 'kbm', 'resp', ['Normal', 'Long'], 0),
    ('head', 'check', 'kbm', 'head', ['Enable'], 1),
    ('serial', 'grid', 'config', [('portmap', 'Port Mapping', 'popup11'), ('com', '#2 COM Type', 'com')]),
    ('com', 'radio', 'serial', 'com', ['RS232', 'IrDA', 'MIDI', 'ASK'], 0),
    ('pcmcia', 'grid', 'config', [('pc_en', 'PCMCIA', 'pc_en'), ('v3', '3V Card', 'v3'),
                                  ('token', 'Token Ring', 'token'), ('ata', 'ATA Mode', 'ata')]),
    ('pc_en', 'check', 'pcmcia', 'pc_en', ['Enable'], 1),
    ('v3', 'check', 'pcmcia', 'v3', ['Enable'], 0),
    ('token', 'radio', 'pcmcia', 'token', ['4Mbps', '16Mbps'], 0),
    ('ata', 'radio', 'pcmcia', 'ata', ['Primary', 'Secondary'], 0),
]
BIND_SPEC = {                                   # page -> CMOS bindings (see engine.S)
    'perf': [('radio', 0x72, 0x30, [0x20, 0x10, 0x00])],
    'speed': [('radio', 0xD8, 0x0F, [0x0C, 0x0D, 0x0E, 0x0C])],
    'sleep': [('spin', 0xD9, 0, 99)],
    'dispoff': [('spin', 0xDC, 0, 17)],
    'resume': [('check', 0xA1, 0x04, 0x00)],
    'lcd': [('radio', 0x70, 0x0C, [0x00, 0x04, 0x08])],
    'batt': [('radio', 0xA6, 0x01, [0x00, 0x01])],
    'fdd': [('check', 0xA7, 0x40, 0x00)],
    'ring': [('check', 0xA1, 0x02, 0x00)],
    'lid': [('check', 0xA1, 0x10, 0x00)],
    'vexp': [('check', 0x72, 0x04, 0x04), ('slave', 0x78, 0x08, 0x08)],
    'dma': [('radio', 0x95, 0x04, [0x00, 0x04])],
    'pad': [('radio', 0x96, 0x03, [0x01, 0x02, 0x03])],
    'typem': [('radio', 0x13, 0x10, [0x00, 0x10])],
    'click': [('check', 0x44, 0x10, 0x10)],
    'disable': [('radio', 0x44, 0x03, [0x00, 0x03])],
    'resp': [('radio', 0x44, 0xA0, [0x00, 0xA0])],
    'head': [('check', 0x44, 0x08, 0x00)],
    'com': [('radio', 0x93, 0x0C, [0x00, 0x04, 0x08, 0x0C])],
    'pc_en': [('check', 0x90, 0x01, 0x00)],
    'v3': [('check', 0x90, 0x02, 0x00)],
    'token': [('radio', 0x20, 0x04, [0x00, 0x04])],
    'ata': [('radio', 0x20, 0x08, [0x08, 0x00])],
}
NPAGES = len(SPEC)
PAGE_IDX = {s[0]: i for i, s in enumerate(SPEC)}


def target_code(t):
    if t == 'config':
        return 1                          # the real Config screen shows page 0
    return MODE_BASE + PAGE_IDX[t] if isinstance(t, str) else t


def build_page(es_orig, v3, name, kind, parent, args, K, my_mode, info, frames):
    """Lay out one page in region v3.  Returns the 39-byte table.  K = shared addresses (V1 code, far-call table)."""
    common, pair_exit, open11 = K["common"], K["pair_exit"], K["open11"]
    my_idx = my_mode - MODE_BASE
    imgs, labs, hits, rects, lines = [], [], [], [], []
    strs = {}

    def string(t):
        if t not in strs:
            strs[t] = v3.alloc(t.encode('latin1') + b'\0')
        return strs[t]

    def centered(text, cx, y, type_=6):
        labs.append(label_e(string(text), max(0x20, (cx - 4 * len(text)) // 8 * 8), y, type_))

    def nav(tgt, fwd=False):              # 6-byte stub: mov ax,target ; jmp common  (fwd: the page starts at its first item)
        code = target_code(tgt) | (0x8000 if fwd and isinstance(tgt, str) and tgt != 'config' else 0)
        return v3.code(lambda at: bytes([0xB8]) + le(code) + bytes([0xE9]) + rel(common, at + 6))

    exit_img = es_orig[0x7DBC + 72:0x7DBC + 96]      # Exit button + corner icon of Config
    exit_lab = es_orig[0x7E1E + 48:0x7E1E + 56]
    cfg_lr = es_orig[0xA0E8 + 16 + 8:0xA0E8 + 16 + 16]
    no_nav = bytes([0, 0, 0, 0, 0, 0xFF, 0xFF])

    # ---------------- full pages: grid of icons with labels below ----------------
    if kind in ('grid', 'irqmap'):
        sel = 0
        if kind == 'grid':
            items = args
            def popup11():                # open the original Serial pop-up (11) from this page; it comes back here
                return v3.code(lambda at: bytes([0xB8]) + le(my_mode) + bytes([0xE9]) + rel(open11, at + 6))
            stubs = [t[1] if isinstance(t, tuple) else (popup11() if t == 'popup11' else nav(t, True)) for _, _, t in items]
            for i, (key, text, t) in enumerate(items):
                x, y = 0x50 + 0x68 * (i % 5), (0x40 if i < 5 else 0xB0)
                imgs.append(image(IC[key], x, y))
                centered(text, x + 0x20, y + 0x44)
                hits.append(hit(x, y, x + 0x3F, y + 0x4F, stubs[i]))
            sel = len(items)
        else:
            for i, (key, text, v) in enumerate((('dma', 'Audio', 'IRQ 5'), ('pad', 'MemoPad', 'IRQ 7'),
                                                ('ring', 'Modem', 'IRQ 3'))):
                x = 0x50 + 0x68 * i
                imgs.append(image(IC[key], x, 0x40))
                centered(text, x + 0x20, 0x84)
                imgs.append(image(UP, x + 0x10, 0xA0, mask=3, scale=1))
                centered(v, x + 0x20, 0xC4)
                imgs.append(image(DOWN, x + 0x10, 0xD8, mask=3, scale=1))
        back = 0x0CDC if parent is None else nav(parent)   # 0CDC = the original Exit handler of Config
        hits.append(hit(0x20, 0x1A0, 0x7F, 0x1BF, back))
        imgs.append(exit_img[:12]); imgs.append(exit_img[12:])
        labs.append(exit_lab)
        images_s = v3.alloc(le(len(imgs)) + b''.join(imgs))
        labels_s = v3.alloc(le(len(labs)) + b''.join(labs))
        hits_s = v3.alloc(le(len(hits)) + b''.join(hits))
        grid = v3.alloc(bytes(list(range(sel)) + [0xFF] * (10 - sel)))
        c = le(images_s, images_s + 2, labels_s, labels_s + 2) + cfg_lr
        b = le(sel, images_s + 2)
        d = (bytes([0, 0, 5, 2, 10]) + le(grid)) if sel else no_nav
        e = le(pair_exit, 0xFFFF if sel else 0, 0, 0)
        return c + le(hits_s, hits_s + 2) + b + d + e

    # ---------------- helpers for option handlers ----------------
    def radio_stub(i, first, n):
        def mk(at):
            c = b'\xb8\x01\x00' + b'\xe8' + rel(0xBFCB, at + 6)
            c += b'\xb8' + le(i) + b'\xbb' + le(first) + b'\xb9' + le(n)
            c += b'\xe9' + rel(0xC0DB, at + len(c) + 3)
            return c
        return v3.code(mk)

    def check_stub(addr):
        def mk(at):
            c = b'\xb8\x01\x00' + b'\xe8' + rel(0xBFCB, at + 6)
            c += b'\xbb' + le(addr) + b'\xb8' + le(CHECK_ON) + b'\x39\x07\x75\x03' + b'\xb8' + le(CHECK_OFF)
            c += b'\x89\x07\x80\x4f\x0b\x01\x6a\x01\x53'
            c += b'\xe8' + rel(0xA91E, at + len(c) + 3) + b'\xc3'
            return c
        return v3.code(mk)

    # ---------------- IRQ mapping: the look of the Serial port mapping pop-up (screen 11) ----------------
    if kind == 'irqpop':
        c11 = 0xA0E8 + 11 * 16
        cols = [(0xD8, 'Audio', 0), (0x140, 'MemoPad', 1)]               # (x, device, selected row)
        rows = [(0x7E, 0xAE, '5'), (0xD3, 0x103, '10'), (0x128, 0x158, 'Disable')]

        def glyph(d):                 # 16x32 digit bitmap -> 64 raw bytes
            ptr = DIG[d]
            z, n = w16(es_orig, ptr), w16(es_orig, ptr + 2)
            raw = bytes(z) + bytes(es_orig[ptr + 4:ptr + 4 + n])
            return raw + bytes(64 - len(raw))
        g1, g0 = glyph(1), glyph(0)
        raw = b''.join(g1[2 * r:2 * r + 2] + g0[2 * r:2 * r + 2] for r in range(32))      # '10' as one 32x32 bitmap
        z = len(raw) - len(raw.lstrip(b'\0'))
        body = raw[z:].rstrip(b'\0')
        bmp10 = v3.alloc(le(z, len(body)) + body)
        for ci, (cx0, dev, on) in enumerate(cols):                      # radios: column-major, contiguous per device
            for ri, (ry, ly, nm) in enumerate(rows):
                imgs.append(image(RADIO_ON if ri == on else RADIO_OFF, cx0, ry, mask=3, scale=1))
        for ri, (ry, ly, nm) in enumerate(rows):                        # big icons: row-major (the selectable ones)
            for ci, (cx0, dev, on) in enumerate(cols):
                x, y = cx0 + 0x20, ry - 0x10
                other = cols[1 - ci][2]
                gray = 0xC4 if (nm != 'Disable' and other == ri) else 0xC0         # the other device owns this IRQ
                if nm == '5':
                    imgs.append(image(DIG[5], x + 0x10, y, w=0x10, h=0x20, flags=gray))
                elif nm == '10':
                    imgs.append(image(bmp10, x, y, flags=gray))
                else:
                    imgs.append(image(0x462D, x, y))
                text = nm if nm == 'Disable' else '%s %s' % (dev, nm)
                centered(text, cx0 + 0x38, ly)
        imgs.append(image(OK_ICON, 0x60, 0x177, mask=0xFF, scale=1))
        imgs.append(image(CANCEL_ICON, 0xC8, 0x177, mask=0xFF, scale=1))
        imgs.append(image(IC['irqmap'], 0x200, 0x177, mask=0xFF, scale=1))
        labs.append(label_e(0x7719, 0x88, 0x17F))
        labs.append(label_e(0x7720, 0xF0, 0x17F))
        images_s = v3.alloc(le(len(imgs)) + b''.join(imgs))
        first = images_s + 2
        info['irq_first'] = first
        for ri, (ry, ly, nm) in enumerate(rows):
            for ci, (cx0, dev, on) in enumerate(cols):
                k = ri * 2 + ci
                hits.append(hit(cx0, ry - 0x10, cx0 + 0x5F, ry + 0x2F,
                                v3.code(lambda at, k=k: (bytes([0xB8]) + le(k) + bytes([0xBE]) + le(K['FT_IRQ'])
                                                         + bytes([0xE9]) + rel(K['fcall'], at + 9)))))
        ps = nav(parent)
        okst = v3.code(lambda at: bytes([0xBA]) + le(target_code(parent)) + bytes([0xB8]) + le(my_idx)
                       + bytes([0xE9]) + rel(K['v1_ok'], at + 9))
        hits.append(hit(0x60, 0x177, 0xBF, 0x196, okst))
        hits.append(hit(0xC8, 0x177, 0x127, 0x196, ps))
        hits_s = v3.alloc(le(len(hits)) + b''.join(hits))
        labels_s = v3.alloc(le(len(labs)) + b''.join(labs))
        pair_ok = v3.alloc(le(0x70, 0x180))
        pair_cancel = v3.alloc(le(0xD0, 0x180))
        grid = v3.alloc(bytes(range(6)))
        c = le(images_s, images_s + 2, labels_s, labels_s + 2) + es_orig[c11 + 8:c11 + 16]      # the standard pop-up frame
        return (c + le(hits_s, hits_s + 2) + le(6, first + 12 * 6) + bytes([0, 0, 2, 3, 6]) + le(grid)
                + le(pair_cancel, pair_ok, 0xFFFF, 0))

    # ---------------- dialogs (half-height pop-up) ----------------
    big = True                          # one pop-up size for every dialog (inner area 0x84 high)
    T, inner = 0x80, 0x84
    it = T + 0x10
    bs = it + inner
    btn = bs + 0x0F
    lines_s, rects_s = frames[big]                          # the pop-up frame is shared (region V6)
    icon_key = args[0]
    parent_stub = nav(parent)
    has_bind = name in BIND_SPEC or kind == 'resume'
    if has_bind:
        ok_stub = v3.code(lambda at: bytes([0xBA]) + le(target_code(parent)) + bytes([0xB8]) + le(my_idx)
                          + bytes([0xE9]) + rel(K['v1_ok'], at + 9))
    else:
        ok_stub = parent_stub
    opt_specs = []                         # (kind, image ptr, label); the options come first in the image array
    if kind == 'radio':
        _, choices, on = args
        for i, c in enumerate(choices):
            opt_specs.append(('radio', RADIO_ON if i == on else RADIO_OFF, c))
    elif kind == 'check':
        _, choices, on = args
        opt_specs.append(('check', CHECK_ON if on == 1 else CHECK_OFF, choices[0]))
    elif kind == 'resume':
        opt_specs.append(('rcheck', CHECK_ON, 'Enable'))
        opt_specs.append(('alarm', IC['time'], 'Time...'))
    n = len(opt_specs)
    pitch = min(0x70, 0x1C0 // max(n, 1))
    left = 0x140 - pitch * n // 2
    for i, (k, ptr, text) in enumerate(opt_specs):
        cx = left + pitch * i + pitch // 2
        imgs.append(image(ptr, cx - 0x10, it + 0x22, mask=(0x0F if k == 'alarm' else 3), scale=1))
        centered(text, cx, it + 0x48)
    if kind == 'note':
        for j, t in enumerate(args[1]):
            centered(t, 0x140, it + 0x28 + 0x18 * j)
    cy = it + 0x42                      # spin: the arrangement of the Font Window address of the Memory pop-up
    x0 = 0x140 - (32 + 10 + 32) // 2
    ax_ = x0 + 42
    if kind == 'spin':
        imgs.append(image(UP, ax_, cy - 0x24, scale=1))
        imgs.append(image(DOWN, ax_, cy + 4, scale=1))
    imgs.append(image(OK_ICON, 0x60, btn, mask=0xFF, scale=1))
    imgs.append(image(CANCEL_ICON, 0xC8, btn, mask=0xFF, scale=1))
    imgs.append(image(IC[icon_key], 0x200, btn, mask=0xFF, scale=1))
    if kind == 'spin':
        _, value, unit = args
        for j, ch in enumerate(value.rjust(2, '0')):
            imgs.append(image(DIG[int(ch)], x0 + 16 * j, cy - 0x10, scale=1, w=0x10, h=0x20))
        centered(unit, 0x140, cy + 0x24)
    labs.append(label_e(0x7719, 0x88, btn + 8))
    labs.append(label_e(0x7720, 0xF0, btn + 8))
    images_s = v3.alloc(le(len(imgs)) + b''.join(imgs))
    img_first = images_s + 2

    # hit rectangles + handler code (the handlers need the image array address)
    def fstub(arg, ft):                 # mov ax,arg ; mov si,ft ; jmp fcall
        return v3.code(lambda at: (bytes([0xB8]) + le(arg & 0xFFFF) + bytes([0xBE]) + le(K[ft])
                                   + bytes([0xE9]) + rel(K['fcall'], at + 9)))
    for i, (k, ptr, text) in enumerate(opt_specs):
        cx = left + pitch * i + pitch // 2
        if k == 'radio':
            h = radio_stub(i, img_first, n)
        elif k == 'rcheck':
            h = fstub(0, 'FT_RESUME')
        elif k == 'alarm':
            h = v3.code(lambda at: bytes([0xE9]) + rel(K['alarm_open'], at + 3))
        else:
            h = check_stub(img_first + 12 * i)
        hits.append(hit(cx - 0x28, it + 0x20, cx + 0x27, it + 0x5A, h))
    if kind == 'spin':
        hits.append(hit(ax_, cy - 0x24, ax_ + 0x1F, cy - 5, fstub(1, 'FT_SPIN')))
        hits.append(hit(ax_, cy + 4, ax_ + 0x1F, cy + 0x23, fstub(-1, 'FT_SPIN')))
    hits.append(hit(0x60, btn, 0xBF, btn + 0x1F, ok_stub))
    hits.append(hit(0xC8, btn, 0x127, btn + 0x1F, parent_stub))
    hits_s = v3.alloc(le(len(hits)) + b''.join(hits))
    labels_s = v3.alloc(le(len(labs)) + b''.join(labs))
    pair_ok = v3.alloc(le(0x70, btn + 8))
    pair_cancel = v3.alloc(le(0xD0, btn + 8))
    if kind == 'spin':                          # selectable: the two arrows (Space); Enter = OK
        grid = v3.alloc(bytes([0, 1]))
        d = bytes([0, 0, 1, 2, 2]) + le(grid)
        b = le(2, img_first)
        e = le(pair_cancel, pair_ok, 0xFFFF, 0)
    elif n:
        grid = v3.alloc(bytes(range(n)))
        d = bytes([0, 0, n, 1, n]) + le(grid)
        b = le(n, img_first)
        e = le(pair_cancel, pair_ok, 0xFFFF, 0)
    else:
        d = no_nav
        b = le(0, 0)
        e = le(pair_cancel, pair_ok, 0, 0)
    # CMOS bindings of this page (see engine.S)
    if kind == 'resume':
        info['res_first'] = img_first
    rec = b''
    for r in BIND_SPEC.get(name, []):
        if r[0] == 'radio':
            rec += bytes([1, r[1], r[2], len(r[3])]) + le(img_first) + bytes(r[3])
        elif r[0] == 'check':
            rec += bytes([2, r[1], r[2], r[3]]) + le(img_first)
        elif r[0] == 'slave':
            rec += bytes([3, r[1], r[2], r[3]])
        elif r[0] == 'spin':
            rec += bytes([4, r[1], r[2], r[3]]) + le(img_first + 12 * 5) + bytes([2])
    if rec:
        info.setdefault('binds', {})[my_idx] = rec + b'\0'
    c = le(images_s, images_s + 2, labels_s, labels_s + 2, lines_s, lines_s + 2, rects_s, rects_s + 2)
    return c + le(hits_s, hits_s + 2) + b + d + e


def frame_shapes(big):
    """(rects, lines) of the half-height pop-up frame (big: 0x84 high inner area, else 0x68)."""
    T, inner = (0x80, 0x84) if big else (0x8C, 0x68)
    it = T + 0x10
    bs = it + inner
    B = bs + 0x4F
    btn = bs + 0x0F
    Ln = B - T + 1
    rects = [le(0x50, T, 0x22F, T + 0xF) + bytes([0x0F, 0x10]), le(0x50, it, 0x5F, B - 0x50) + bytes([0x0F, 0x10]),
             le(0x220, it, 0x22F, B - 0x50) + bytes([0x0F, 0x10]), le(0x60, it, 0x21F, bs - 1) + bytes([3, 0x10]),
             le(0x50, bs, 0x22F, B) + bytes([0x0F, 0x10]), le(0x200, btn, 0x220, btn + 0x20) + bytes([3, 0x10])]
    lines = []
    for x, y, n_, k in ((0x50, T, 0x1E0, 0x12), (0x51, T + 1, 0x1DE, 0x12), (0x50, T, Ln, 0x10), (0x51, T + 1, Ln - 2, 0x10),
                        (0x22E, T + 1, Ln - 2, 0x10), (0x22F, T, Ln, 0x10), (0x50, B, 0x1E0, 0x12), (0x51, B - 1, 0x1DE, 0x12),
                        (0x60, btn, 0x61, 0x12), (0xC0, btn, 0x21, 0x10), (0x60, btn + 0x20, 0x61, 0x12), (0x60, btn, 0x21, 0x10),
                        (0xC8, btn, 0x61, 0x12), (0x128, btn, 0x21, 0x10), (0xC8, btn + 0x20, 0x61, 0x12), (0xC8, btn, 0x21, 0x10)):
        lines.append(le(x, y, n_) + bytes([0, k]))
    return rects, lines


def build_parallel(es, es_orig, v5, v1_fcall, ft_syms):
    """Parallel pop-up (screen 10): remove the printer icon + label and put ECP / EPP radio buttons in that place
    (a radio group of four with Bi-/Uni-directional).  The images array grows by 3 entries into the space of the
    labels array, which moves (with the hits array) to region V5 together with the new handlers."""
    IMG, LAB, HIT = 0x80CE, 0x8190, 0x807C            # entry arrays of screen 10 (counts at -2)
    assert w16(es_orig, 0x80CC) == 16 and w16(es_orig, 0x818E) == 11 and w16(es_orig, 0x807A) == 8
    old = [bytes(es_orig[IMG + 12 * i:IMG + 12 * i + 12]) for i in range(16)]
    R_ECP, R_EPP = IMG, IMG + 18 * 12
    syms = dict(R_ECP=R_ECP, R_EPP=R_EPP, V1_FCALL=v1_fcall, **ft_syms)
    code, sym = asm_at('par.S', v5.off, syms)
    v5.alloc(code)
    ecp_radio = le(RADIO_ON, 0x70, 0x88) + bytes([0x20, 0x20, 5, 3, 1, 0xC0])
    epp_radio = le(RADIO_OFF, 0xD8, 0x88) + bytes([0x20, 0x20, 5, 3, 1, 0xC0])
    ecp_icon = le(IC['pad'], 0x90, 0x78) + bytes([0x20, 0x20, 5, 0x0F, 2, 0xC0])
    epp_icon = le(IC['dma'], 0xF8, 0x78) + bytes([0x20, 0x20, 5, 0x0F, 2, 0xC0])
    new = [ecp_radio] + old[1:13] + [ecp_icon, epp_icon] + old[13:16] + [epp_radio]
    p16(es, 0x80CC, len(new))
    es[IMG:IMG + 12 * len(new)] = b''.join(new)
    assert IMG + 12 * len(new) <= 0x81E8
    # labels: drop 'Parallel', add ECP / EPP; hits: ECP / EPP added before OK / Cancel
    s_ecp, s_epp = v5.alloc(b'   ECP\0'), v5.alloc(b'   EPP\0')
    olab = [bytes(es_orig[LAB + 8 * i:LAB + 8 * i + 8]) for i in range(11)]
    labs = olab[1:] + [le(s_ecp, 0x88, 0xB8) + bytes([6, 0xC0]), le(s_epp, 0xF0, 0xB8) + bytes([6, 0xC0])]
    lab_at = v5.alloc(le(len(labs)) + b''.join(labs))
    ohit = [bytearray(es_orig[HIT + 10 * i:HIT + 10 * i + 10]) for i in range(8)]
    p16(ohit[0], 8, sym['h_bi'])
    p16(ohit[1], 8, sym['h_uni'])
    hits = ([bytes(h) for h in ohit[:6]] + [hit(0x70, 0x78, 0xCF, 0xB7, sym['h_ecp']), hit(0xD8, 0x78, 0x137, 0xB7, sym['h_epp'])]
            + [bytes(h) for h in ohit[6:]])
    hit_at = v5.alloc(le(len(hits)) + b''.join(hits))
    # tables of screen 10
    C10, A10, B10 = 0xA0E8 + 16 * 10, 0x9FCC + 4 * 10, 0xA05A + 4 * 10
    p16(es, C10 + 4, lab_at)
    p16(es, C10 + 6, lab_at + 2)
    p16(es, A10, hit_at)
    p16(es, A10 + 2, hit_at + 2)
    assert w16(es_orig, B10) == 6 and w16(es_orig, B10 + 2) == 0x8122
    p16(es, B10, 8)                                   # selectable: the 6 icons + ECP + EPP icons (images 7..14)
    assert es_orig[0x9E64:0x9E6C] == bytes([255, 255, 0, 1, 2, 3, 4, 5])
    es[0x9E64:0x9E6C] = bytes([6, 7, 0, 1, 2, 3, 4, 5])
    # the original pop-up handlers highlight Config item 3 when they close; our Config has Parallel at 7
    for a_ in (0x10EC, 0x10F3):
        assert es[a_] == 3
        es[a_] = 7


HOOK_SITE = 0xC16D        # draw routine: original 'mov [0142h],0FFh ; mov [0144h],0' -> 'call far BLOB_SEG:0000' (our hook)
HOOK_ORIG = bytes.fromhex('c7064201ff00c70644010000')


def menu_state(bios):
    """('none' | 'patched' | 'unknown', detail): is the Easy-Setup menu patch in the image?"""
    try:
        es = lzw_dec(bytes(bios[STUB_END:0x20000]))[0]
    except Exception:
        return 'unknown', 'cannot unpack Easy-Setup'
    site = bytes(es[HOOK_SITE:HOOK_SITE + 12])
    if site == HOOK_ORIG:
        return 'none', ''
    if site[:5] == b'\x9a\x00\x00' + BLOB_SEG.to_bytes(2, 'little') and site[5:] == b'\x90' * 7:
        return 'patched', ''
    return 'unknown', 'hook site differs'


def main(src, dst):
    bios = bytearray(open(src, 'rb').read())
    if len(bios) != 0x40000:
        sys.exit('not patched: %s is not 256KB' % src)
    state, detail = menu_state(bios)
    if state == 'patched':
        open(dst, 'wb').write(bios)
        print('already patched %s -> %s' % (src, dst))
        return
    if state != 'none':
        sys.exit('not patched: ' + detail)
    es, _ = lzw_dec(bytes(bios[STUB_END:0x20000]))
    es = bytearray(es)
    es_orig = bytes(es)
    v1, v3, v5 = Region(V1_OFF, V1_END, es), Region(V3_OFF, V3_END, es), Region(V5_OFF, V5_END, es)
    p2, p3, v6 = Region(P2_OFF, P2_END, es), Region(P3_OFF, P3_END, es), Region(V6_OFF, V6_END, es)
    frames = {}
    for big in (True,):
        rects, lines = frame_shapes(big)
        ls = v6.alloc(le(len(lines)) + b''.join(lines))
        rs = v6.alloc(le(len(rects)) + b''.join(rects))
        frames[big] = (ls, rs)
    v4len = V4_END - V4_OFF
    IDX = {s[0]: i for i, s in enumerate(SPEC)}

    # ================= permanent areas: variables, always-resident code, far-call table =================
    modevar = p2.alloc(le(0))                    # mode (page) the hook should show
    parent_var = p2.alloc(le(0))                 # page to redraw when an original pop-up opened from it closes
    pending_var = p2.alloc(le(0))                # second target to go to after the first one has been drawn
    alarm_var = p2.alloc(le(0))                  # 1 while the Date/Time screen edits the alarm time
    sel_var = p3.alloc(bytes(NPAGES + 2))        # remembered selection per page
    fartab = p3.alloc(bytes(len(FT) * 4))        # far pointers (offset, segment) of the engine entries
    psyms = dict(MODEVAR=modevar, SEL=sel_var, HOST=HOST, MODE_BASE=MODE_BASE)
    pcode, psym = asm_at('p2.S', p2.off + p2.cur, psyms)
    p2.alloc(pcode)

    # ================= V1: shared code; the pages need its addresses and it needs the page addresses =================
    pair_exit = v1.alloc(le(0x30, 0x1A8))
    code_at = v1.off + v1.cur
    ft_syms = {n: off for n, off in FT.items()}
    vsyms = dict(CUR_IDX=psym['cur_idx'], MODEVAR=modevar, PARENT=parent_var, PENDING=pending_var, ALARM=alarm_var,
                 SEL=sel_var, FARTAB=fartab, HOST=HOST, MODE_BASE=MODE_BASE, RESTORE3=RESTORE3, BLOB_SEG=BLOB_SEG,
                 RES_FIRST=V3_OFF, RESUME_CODE=MODE_BASE + IDX['resume'], POWER_CODE=MODE_BASE + IDX['power'], **ft_syms)
    code, sym = asm_at('v1.S', code_at, vsyms)
    K = dict(common=sym['common'], pair_exit=pair_exit, open11=sym['open11'], fcall=sym['v1_fcall'],
             v1_ok=sym['v1_ok'], alarm_open=sym['alarm_open'], **ft_syms)

    def build_all(info):
        out = []
        for idx, s in enumerate(SPEC):
            kind, parent = s[1], s[2]
            r = Region(V4_OFF, V4_END, es) if idx == 0 else Region(V3_OFF, V3_END, es)
            args = s[3] if kind == 'grid' else s[3:]
            tbl = build_page(es_orig, r, s[0], kind, parent, args, K, MODE_BASE + idx, info, frames)
            assert len(tbl) == TBL_LEN, (s[0], len(tbl))
            out.append((r.used(), tbl, r.cur))
        return out
    info = {}
    build_all(info)                                              # pass 1: find the pages' image arrays
    vsyms['RES_FIRST'] = info['res_first']
    code2, sym2 = asm_at('v1.S', code_at, vsyms)
    assert sym2 == sym and len(code2) == len(code)
    v1.alloc(code2)
    info2 = {}
    pages = build_all(info2)
    assert info2['res_first'] == info['res_first'] and info2['irq_first'] == info['irq_first']

    # ================= the CMOS engine (blob segment) =================
    esyms = dict(IRQ_FIRST=info['irq_first'], RES_FIRST=info['res_first'], PAR_IMG=0x80CE, IDX_IRQMAP=IDX['irqmap'],
                 IDX_RESUME=IDX['resume'], MODEVAR=modevar, MODE_BASE=MODE_BASE, BIND_DIR=BIND_DIR_OFF)
    for d in range(10):
        esyms['DIG%d' % d] = DIG[d]
    ecode, esym = asm_at('engine.S', ENG_OFF, esyms)
    assert len(ecode) <= BIND_DIR_OFF - ENG_OFF, len(ecode)
    es[P2_OFF:P2_END] = p2.ours()                # permanent: written straight into the image
    es[P3_OFF:P3_END] = p3.ours()
    ENT = {'FT_COMMIT': 'f_e_commit', 'FT_SPIN': 'f_e_spin', 'FT_IRQ': 'f_e_irq', 'FT_PAR': 'f_e_par',
           'FT_PAR_COMMIT': 'f_e_par_commit', 'FT_DEFAULTS': 'f_e_defaults', 'FT_RESUME': 'f_e_resume',
           'FT_ALARM_LOAD': 'f_e_alarm_load', 'FT_ALARM_COMMIT': 'f_e_alarm_commit'}
    for name, ft in FT.items():
        p16(es, fartab + ft, esym[ENT[name]])
        p16(es, fartab + ft + 2, BLOB_SEG)

    # ================= Parallel pop-up (screen 10) =================
    build_parallel(es, es_orig, v5, sym['v1_fcall'], ft_syms)

    # ================= tables: Config (screen 1) shows page 0 =================
    t0 = pages[0][1]
    C1, A1, B1 = 0xA0E8 + 16, 0x9FCC + 4, 0xA05A + 4
    es[C1:C1 + 8] = t0[0:8]                                  # C[1]: images, labels (lines/rects stay the original ones)
    es[A1:A1 + 4] = t0[16:20]                                # A[1]: hits
    es[B1:B1 + 4] = t0[20:24]                                # B[1]: selectable images
    assert es[0x9E56:0x9E60] == bytes([0, 1, 2, 3, 4, 5, 0xFF, 0xFF, 0xFF, 0xFF])
    es[0x9E56:0x9E60] = bytes(range(10))                     # nav grid of Config: 10 items
    # original pop-ups pass the Config item to highlight when they close: SystemBoard 4 -> 1
    assert es[0x118D] == 4
    es[0x118D] = 1
    ip = w16(es_orig, 0xA0E8 + 16 * 13 + 2)                  # images of screen 13
    for k_ in range(4):                                      # its corner icon -> our Initialize icon
        if w16(es_orig, ip + 12 * k_ + 2) == 0x200:
            p16(es, ip + 12 * k_, IC['init'])
    for a_ in (0x11EB, 0x1208):                              # Initialize pop-up (13): Config item 5 -> 9
        assert es[a_] == 5
        es[a_] = 9
    # pop-up OK / Cancel: 'mov [13Eh],1 ; mov [140h],1' -> call popup_close (redraws a virtual parent page)
    for site in (0x1237, 0x125B):
        assert es[site:site + 12] == bytes.fromhex('c7063e010100c70640010100')
        es[site:site + 12] = bytes([0xE8]) + rel(sym['popup_close'], site + 3) + bytes([0x90]) * 9
    # OK of the Parallel / Initialize pop-ups: 'call 122A' -> par_ok / init_ok (122A + the engine)
    for site, tgt in ((0x10EE, sym['par_ok']), (0x11ED, sym['init_ok'])):
        assert es[site] == 0xE8 and (site + 3 + w16(es, site + 1)) & 0xFFFF == 0x122A, hex(site)
        es[site:site + 3] = bytes([0xE8]) + rel(tgt, site + 3)
    # Date/Time screen as the alarm editor: OK / Cancel
    assert es[0x17C9:0x17CF] == bytes.fromhex('b80100e8fca7')
    es[0x17C9:0x17CF] = bytes([0xE8]) + rel(sym['alarm_ok'], 0x17CC) + bytes([0x90]) * 3
    assert es[0x17C5:0x17C8] == bytes.fromhex('e89ceb')
    es[0x17C5:0x17C8] = bytes([0xE8]) + rel(sym['alarm_cancel'], 0x17C8)
    # draw routine: initial highlight 'xor ax,ax ; call C79' -> call selhook (restores the remembered selection)
    assert es[0xC31A:0xC31F] == bytes.fromhex('33c0e85a49')
    es[0xC31A:0xC31F] = bytes([0xE8]) + rel(psym['selhook'], 0xC31D) + bytes([0x90, 0x90])
    assert es[0xC16D:0xC179] == bytes.fromhex('c7064201ff00c70644010000')
    es[0xC16D:0xC179] = bytes([0x9A]) + le(0x0000, BLOB_SEG) + bytes([0x90]) * 7   # call far BLOB_SEG:0000

    C_H, A_H, B_H = 0xA0E8 + 16 * HOST, 0x9FCC + 4 * HOST, 0xA05A + 4 * HOST
    D_H, E_H = 0x9D4E + 7 * HOST, 0x9EB2 + 8 * HOST
    orig_tbl = bytes(es_orig[C_H:C_H + 16] + es_orig[A_H:A_H + 4] + es_orig[B_H:B_H + 4]
                     + es_orig[D_H:D_H + 7] + es_orig[E_H:E_H + 8])
    assert len(orig_tbl) == TBL_LEN

    # ================= blob: hook, restore3, engine, binding directory, regions, host table, page directory, pages =================
    off = BIND_DIR_OFF + 2 * NPAGES + 0x20
    layout = {'ORIG1': off, 'OURS1': off + v1.len}
    off += 2 * v1.len
    layout['ORIG5'], layout['OURS5'] = off, off + v5.len
    off += 2 * v5.len
    layout['ORIG6'], layout['OURS6'] = off, off + v6.len
    off += 2 * v6.len
    layout['ORIG3'] = off
    off += v3.len
    orig_tbl_at = off
    off += TBL_LEN
    layout['BACKUP4'] = off
    off += v4len
    dir_at = off
    off += DIR_LEN * NPAGES
    data, dir_b = b'', b''
    for used, tbl, ln in pages:
        dir_b += le(off + len(data), ln) + tbl
        data += used
    rec_at = off + len(data)
    bind_dir, recs = b'', b''
    for i in range(NPAGES):
        if i in info2.get('binds', {}):
            bind_dir += le(rec_at + len(recs))
            recs += info2['binds'][i]
        else:
            bind_dir += le(0)
    hsyms = dict(V1_OFF=V1_OFF, V1_LEN=v1.len, V3_OFF=V3_OFF, V3_LEN=v3.len, V4_OFF=V4_OFF, V4_LEN=v4len,
                 V5_OFF=V5_OFF, V5_LEN=v5.len, V6_OFF=V6_OFF, V6_LEN=v6.len, SEL=sel_var, SEL_LEN=NPAGES + 2,
                 ALARM=alarm_var, ENG_INIT=esym['eng_init'], ENG_PAR_LOAD=esym['eng_par_load'],
                 ORIG_TBL=orig_tbl_at, DIR=dir_at, DIR_LEN=DIR_LEN, HOST=HOST, MODE_BASE=MODE_BASE,
                 MODE_LAST=MODE_BASE + NPAGES - 1,
                 MODEVAR=modevar, RESTORE3=RESTORE3, C_HOST=C_H, A_HOST=A_H, B_HOST=B_H, D_HOST=D_H, E_HOST=E_H, **layout)
    hook, _ = asm_at('hook.S', 0, hsyms)
    assert len(hook) <= ENG_OFF, len(hook)
    blob = hook.ljust(ENG_OFF, b'\0')
    blob += ecode.ljust(BIND_DIR_OFF - ENG_OFF, b'\0')
    blob += bind_dir.ljust(2 * NPAGES + 0x20, b'\0')
    blob += v1.orig + v1.ours()
    blob += v5.orig + v5.ours()
    blob += v6.orig + v6.ours()
    blob += v3.orig
    blob += orig_tbl + bytes(v4len) + dir_b + data + recs
    assert len(blob) == rec_at + len(recs), (len(blob), rec_at + len(recs))
    assert (BIND_DIR_OFF + 2 * NPAGES + 0x20) <= layout['ORIG1']

    # ================= repack =================
    assert len(es) <= BLOB_ES
    es += b'\0' * (BLOB_ES - len(es)) + blob
    assert BLOB_ES + len(blob) < 0x40000, hex(BLOB_ES + len(blob))   # below the relocated stub at 9000:0
    comp = lzw_enc(bytes(es))
    assert STUB_END + len(comp) < 0x1FFFF, len(comp)
    low = bytearray(bios[:STUB_END]) + comp
    low += b'\xff' * (0x20000 - len(low))
    low[0x1FFFF] = 0
    low[0x1FFFF] = (-sum(low)) & 0xFF
    bios[:0x20000] = low
    open(dst, 'wb').write(bios)
    print('patched %s -> %s' % (src, dst))
    if os.environ.get('PS2MENU_VERBOSE'):
        big = max(pages, key=lambda p: p[2])
        print('RES_FIRST 0x%X IRQ_FIRST 0x%X' % (info['res_first'], info['irq_first']))
        print('V1 %d/%d  V5 %d/%d  V6 %d/%d  P2 %d/%d  P3 %d/%d  %d pages (largest %d/%d bytes), hook %d, engine %d/%d, blob %d bytes, stream ends 0x%X'
              % (v1.cur, v1.len, v5.cur, v5.len, v6.cur, v6.len, p2.cur, p2.len, p3.cur, p3.len, NPAGES, big[2], v3.len,
                 len(hook), len(ecode), BIND_DIR_OFF - ENG_OFF, len(blob), STUB_END + len(comp)))


if __name__ == '__main__':
    if sys.argv[1:2] == ['--check'] and len(sys.argv) == 3:
        data = open(sys.argv[2], 'rb').read()
        st, det = menu_state(data) if len(data) == 0x40000 else ('unknown', 'not 256KB')
        print({'none': 'not patched', 'patched': 'patched', 'unknown': 'unknown: ' + det}[st])
        sys.exit({'none': 1, 'patched': 0, 'unknown': 2}[st])
    if len(sys.argv) != 3:
        sys.exit('usage: pc110_ps2menupatch.py <in.bin> <out.bin> | --check <in.bin>')
    try:
        main(sys.argv[1], sys.argv[2])
    except AssertionError as e:
        import traceback
        line = traceback.extract_tb(e.__traceback__)[-1].lineno
        sys.exit('not patched: unexpected input (check failed at line %d%s)' % (line, ': %s' % e if str(e) else ''))
