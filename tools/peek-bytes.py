# -*- coding: utf-8 -*-
"""
peek-bytes.py — 读取二进制指定区间十六进制（默认读原版备份 .h.bak）
用法: python peek-bytes.py 0x17D3460 0x60 [dll路径可选]
"""
import sys

dll = r"<Weixin.dll 或原版备份的路径(也可用第3个参数传入)>"
start = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x17D3460
length = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x60
if len(sys.argv) > 3:
    dll = sys.argv[3]

data = open(dll, 'rb').read()
chunk = data[start:start + length]
print(f"file {dll}")
print(f"offset 0x{start:X} .. 0x{start+length:X} ({length} bytes):")
# 每行 16 字节, 带地址
for i in range(0, len(chunk), 16):
    row = chunk[i:i + 16]
    hexs = ' '.join(f'{b:02X}' for b in row)
    print(f"  0x{start+i:08X}  {hexs}")
