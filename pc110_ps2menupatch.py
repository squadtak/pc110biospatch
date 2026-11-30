#!/usr/bin/env python3
"""Build a PC110 BIOS whose Easy-Setup Config screen is replaced by the planned Config tree (see
../DESIGN_TREE.md, ../LAYOUT_RULES.md): a UI-only mock-up with navigable sub menus and dialogs.

The pages are "virtual screens" (borrowed screen number HOST + mode code 0x60+page in [013Eh]); every page is a
small block of DS data (images/labels/hits/code stubs) that the hook (hook.S) copies into the DS region V3.
UI only: radio buttons / check boxes toggle on screen, nothing is written to CMOS yet.

usage: pc110_ps2menupatch.py <orig_bios.BIN> <out.BIN>
needs GNU as / objcopy on PATH (msys2 ucrt64).
"""
import os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lzw import lzw_dec
from lzwenc import lzw_enc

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


def assemble_hook(syms):
    with tempfile.TemporaryDirectory() as t:
        o, bn = os.path.join(t, 'h.o'), os.path.join(t, 'h.bin')
        cmd = ['as', '-o', o] + [f'--defsym={k}={v}' for k, v in syms.items()] + [os.path.join(HERE, 'hook.S')]
        subprocess.check_call(cmd)
        subprocess.check_call(['objcopy', '-O', 'binary', '-j', '.text', o, bn])
        return open(bn, 'rb').read()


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


def main(src, dst):
    bios = bytearray(open(src, 'rb').read())
    assert len(bios) == 0x40000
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
    big = max(pages, key=lambda p: p[2])
    print('RES_FIRST 0x%X IRQ_FIRST 0x%X' % (info['res_first'], info['irq_first']))
    print('V1 %d/%d  V5 %d/%d  V6 %d/%d  P2 %d/%d  P3 %d/%d  %d pages (largest %d/%d bytes), hook %d, engine %d/%d, blob %d bytes, stream ends 0x%X'
          % (v1.cur, v1.len, v5.cur, v5.len, v6.cur, v6.len, p2.cur, p2.len, p3.cur, p3.len, NPAGES, big[2], v3.len,
             len(hook), len(ecode), BIND_DIR_OFF - ENG_OFF, len(blob), STUB_END + len(comp)))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
