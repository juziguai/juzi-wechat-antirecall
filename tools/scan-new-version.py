# -*- coding: utf-8 -*-
"""
scan-new-version.py — 升级前预扫描: 新版 Weixin.dll vs 旧版(原版备份)
用法:
  python scan-new-version.py <new_weixin.dll> <old_weixin.dll>

检查内容:
  1) P1/P2 特征码在双方 .text 内的命中数/位置(必须各 1 处; 命中即说明该版本可套用同一补丁配方)
  2) 站点邻域 ±SPAN 字节逐字节对比 —— 判断函数体是否变动
     (关键: P3 补丁依赖 [r8+0x148] 结构体偏移; 若邻域字节级一致, 则该偏移语义仍成立)
  3) 新版 .text 内首个 >=56B CC 洞穴地址(跳板落脚点, 安装时自动定位)
"""
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

import pefile

# 与产品工具 release\JuziWeChatAntiRecall.ps1 内定版特征码保持一致
P1_PAT = '4C 8D 85 ?? ?? ?? ?? 48 89 F1 48 89 C2 41 89 D9 ??'
P2_PAT = 'C6 44 24 28 01 C6 44 24 20 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 89 F0'
SPAN = 512
CAVE_RUN = 56


def text_range(path):
    """返回 (raw_start, raw_end)  基于 PE 节表"""
    pe = pefile.PE(path, fast_load=True)
    for s in pe.sections:
        if s.Name.rstrip(b'\x00') == b'.text':
            raw = s.PointerToRawData
            size = min(s.SizeOfRawData, s.Misc_VirtualSize)
            return raw, raw + size
    raise RuntimeError('no .text in ' + path)


def find_masked(data, pat_str, rng):
    """通配符掩码搜索(?? = 任意字节), 返回命中偏移列表"""
    toks = pat_str.split()
    pat = bytes(0 if t == '??' else int(t, 16) for t in toks)
    mask = bytes(0 if t == '??' else 0xFF for t in toks)
    n = len(pat)
    first = bytes([pat[0]])
    hits = []
    start, end = rng
    i = data.find(first, start, end - n + 1)
    while i != -1:
        ok = True
        for k in range(n):
            if mask[k] and data[i + k] != pat[k]:
                ok = False
                break
        if ok:
            hits.append(i)
        i = data.find(first, i + 1, end - n + 1)
    return hits


def load(path):
    with open(path, 'rb') as f:
        b = f.read()
    return b, text_range(path)


def main():
    new_path, old_path = sys.argv[1], sys.argv[2]
    newb, nrng = load(new_path)
    oldb, orng = load(old_path)
    print('新版: %s\n  文件 %s B  .text raw 0x%X..0x%X' % (new_path, format(len(newb), ','), nrng[0], nrng[1]))
    print('旧版: %s\n  文件 %s B  .text raw 0x%X..0x%X' % (old_path, format(len(oldb), ','), orng[0], orng[1]))

    for label, pat in (('P1', P1_PAT), ('P2', P2_PAT)):
        hn = find_masked(newb, pat, nrng)
        ho = find_masked(oldb, pat, orng)
        print('\n== %s 命中 ==\n  新版 %d 处: %s\n  旧版 %d 处: %s'
              % (label, len(hn), [hex(x) for x in hn[:5]], len(ho), [hex(x) for x in ho[:5]]))

    if not find_masked(newb, P1_PAT, nrng) or not find_masked(newb, P2_PAT, nrng):
        print('\n!! 新版特征码未命中, 需走重定位流程')
        return
    h1n = find_masked(newb, P1_PAT, nrng)[0]
    h2n = find_masked(newb, P2_PAT, nrng)[0]
    h1o = find_masked(oldb, P1_PAT, orng)[0]
    h2o = find_masked(oldb, P2_PAT, orng)[0]

    print('\n== 站点字节速览(新版) ==')
    print('  P1+16(call): %s   (原版应为 E8 xx xx xx xx)' % newb[h1n + 16:h1n + 21].hex(' '))
    print('  P2+9 (flag): %02X   (原版应为 00)' % newb[h2n + 9])
    print('  P2+10(P3区): %s   (原版应为 48 89 F2 E8 xx xx xx xx)' % newb[h2n + 10:h2n + 18].hex(' '))

    print('\n== 邻域对比 ±%dB(新版 vs 旧版, 按命中位置对齐) ==' % SPAN)
    for label, on, oo in (('P1', h1n, h1o), ('P2', h2n, h2o)):
        a = newb[on - SPAN: on + SPAN]
        b = oldb[oo - SPAN: oo + SPAN]
        diffs = [k for k in range(len(a)) if a[k] != b[k]]
        print('  %s: 差异 %d 字节' % (label, len(diffs)))
        if diffs:
            runs = []
            s0 = p = diffs[0]
            for k in diffs[1:]:
                if k == p + 1:
                    p = k
                else:
                    runs.append((s0, p))
                    s0 = p = k
            runs.append((s0, p))
            for (s0, p0) in runs[:20]:
                st = s0 - SPAN
                ctx_a = max(0, s0 - 4)
                ctx_b = min(len(a), p0 + 5)
                print('    [%+#x .. %+#x] len=%d  new ctx: %s'
                      % (st, p0 - SPAN, p0 - s0 + 1, a[ctx_a:ctx_b].hex(' ')))

    run = b'\xCC' * CAVE_RUN
    pos = newb.find(run, nrng[0], nrng[1])
    print('\n== 新版洞穴 ==\n  首个 >=%dB CC 段: %s  (旧版已知 0x372F988)'
          % (CAVE_RUN, hex(pos) if pos != -1 else '无!'))


if __name__ == '__main__':
    main()
