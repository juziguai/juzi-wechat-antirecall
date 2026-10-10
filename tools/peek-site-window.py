# -*- coding: utf-8 -*-
"""
peek-site-window.py — 站点区域十六进制对照(升级预扫描辅助)
用法: python peek-site-window.py <new.dll> <old.dll>
说明: 偏移取自 scan-new-version.py 的输出(按特征码命中, 升级后偏移会变, 用时改下面常量)
"""
import sys


def dump(path, off, n, tag):
    with open(path, 'rb') as f:
        f.seek(off)
        b = f.read(n)
    print(tag)
    for i in range(0, len(b), 16):
        row = b[i:i + 16]
        print('%08X  %s  |%s|' % (off + i, row.hex(' ').ljust(47),
                                  ''.join(chr(c) if 32 <= c < 127 else '.' for c in row)))


new_path, old_path = sys.argv[1], sys.argv[2]

# 4.1.15.50 vs 4.1.13.65 站点(由 scan-new-version.py 得出)
H2_NEW, H2_OLD = 0x39B43CB, 0x39A015B
H1_NEW, H1_OLD = 0x17E3EB2, 0x17D3472
CAVE_NEW, CAVE_OLD = 0x3717508, 0x372F988

print('==== P2 站点区域 (P2-0x40 起 0x60 字节) ====')
dump(new_path, H2_NEW - 0x40, 0x60, 'NEW:')
dump(old_path, H2_OLD - 0x40, 0x60, 'OLD:')

print('\n==== P1+0x1b0 区域 (0x50 字节) ====')
dump(new_path, H1_NEW + 0x1b0, 0x50, 'NEW:')
dump(old_path, H1_OLD + 0x1b0, 0x50, 'OLD:')

print('\n==== 洞穴区域 ====')
dump(new_path, CAVE_NEW, 0x40, 'NEW (0x3717508):')
dump(old_path, CAVE_OLD, 0x40, 'OLD (0x372F988):')

for tag, p in (('NEW', new_path), ('OLD', old_path)):
    with open(p, 'rb') as f:
        b = f.read()
    print('\n%s 全文件 "48 01 00 00"(disp32=0x148) 出现次数: %d' % (tag, b.count(bytes.fromhex('48 01 00 00'))))
