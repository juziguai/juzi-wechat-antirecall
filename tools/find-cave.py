# -*- coding: utf-8 -*-
"""
find-cave.py — 在 .text 里找 ≥32 字节的连续 0xCC 填充(代码洞穴候选)
输出: 前 12 个候选(file 偏移 + RVA + 长度), 优先靠近 TipAddB(file 0x39A0D30)
"""
import re
import sys
import pefile

DLL = sys.argv[1] if len(sys.argv) > 1 else r"<Weixin.dll 或原版备份的路径>"
pe = pefile.PE(DLL, fast_load=True)
secs = {}
for s in pe.sections:
    nm = s.Name.rstrip(b'\x00').decode(errors='replace')
    secs[nm] = (s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
data = open(DLL, 'rb').read()

va, vs, praw, rs = secs['.text']
print(f".text: VA=0x{va:X} vsize=0x{vs:X} rawoff=0x{praw:X} rawsize=0x{rs:X}")

TARGET_FILE = 0x39A0176  # TipAddB ret 后
end = praw + min(rs, len(data) - praw)
# regex 级扫描(C 速度): ≥32 连续 0xCC
hits = []
for m in re.finditer(rb'\xCC{32,}', data):
    if m.start() >= praw and m.end() <= end:
        hits.append((m.start(), m.end() - m.start()))

print(f"≥32字节 CC 段数量: {len(hits)}")
hits.sort(key=lambda h: abs(h[0] - TARGET_FILE))
for off, ln in hits[:12]:
    rva = off + (va - praw)
    print(f"  file=0x{off:X} RVA=0x{rva:X} len={ln}  distToTip=0x{abs(off - TARGET_FILE):X}")
print("\nDONE")
