# -*- coding: utf-8 -*-
"""
check-prod-patterns.py — 验证产品化特征码的唯一性(为安装器定版)
P1: 4C 8D 85 ?? ?? ?? ?? 48 89 F1 48 89 C2 41 89 D9 E8     (删除调用点邻域)
P2: 56 48 83 EC 30 48 89 D6 C6 44 24 28 01 C6 44 24 20 ?? E8 (TipAddB 头部; ?? = flag 00/01)
同时在 .text 内搜 56 字节 CC 洞穴验证首个候选 = 0x372F988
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
va, vs, praw, rs = secs['.text']
data = open(DLL, 'rb').read()
text = data[praw:praw + min(rs, len(data) - praw)]
print(f".text raw: 0x{praw:X}..0x{praw+len(text):X}")

# P1 (19字节有效特征, 其中 lea disp 与 call rel32 为通配)
p1 = re.compile(rb'\x4C\x8D\x85....\x48\x89\xF1\x48\x89\xC2\x41\x89\xD9\xE8', re.DOTALL)
h1 = [m.start() + praw for m in p1.finditer(text)]
print(f"P1 命中: {len(h1)}")
for h in h1[:5]:
    print(f"  file=0x{h:X}  后随: {data[h:h+19].hex(' ')}")

# P2 (19字节, flag 字节通配)
p2 = re.compile(rb'\x56\x48\x83\xEC\x30\x48\x89\xD6\xC6\x44\x24\x28\x01\xC6\x44\x24\x20.\xE8', re.DOTALL)
h2 = [m.start() + praw for m in p2.finditer(text)]
print(f"P2 命中: {len(h2)}")
for h in h2[:5]:
    print(f"  file=0x{h:X}  前19: {data[h:h+19].hex(' ')}  P3区: {data[h+16:h+24].hex(' ')}")

# 洞穴: 首个 >=56 字节 CC 段
run = b'\xCC' * 56
cave_hits = []
start = 0
while True:
    i = text.find(run, start)
    if i < 0:
        break
    cave_hits.append(i + praw)
    start = i + 1
print(f"≥56字节CC段: {len(cave_hits)}  首个: 0x{cave_hits[0]:X}" if cave_hits else "无")
for h in cave_hits[:6]:
    print(f"  cave file=0x{h:X}")

# 验证已知关键字节
print("\n已知位点核对(原版):")
print("  0x17D3482:", data[0x17D3482:0x17D3482+5].hex(' '), "(应 E8 A9 E0 FF FF)")
print("  0x39A0164:", data[0x39A0164:0x39A0165].hex(' '), "(应 00)")
print("  0x39A0165:", data[0x39A0165:0x39A0165+8].hex(' '), "(应 48 89 F2 E8 D3 E0 F2 FF)")
print("  0x372F988 前24B:", data[0x372F988:0x372F988+24].hex(' '), "(应全 CC)")
print("\nDONE")
