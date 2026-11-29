# -*- coding: utf-8 -*-
"""
db-scan-today.py — 现场取证: 最近 N 分钟的消息与撤回链证据
用法: python db-scan-today.py [最近分钟数, 默认90]
数据源: chatlog 解密产物 (work\decrypted\message_*.db)
判定: ① 原消息行保留 ② 提示行(local_type=10000 含"撤回") server_id 应 = 原消息 server_id + 1
"""
import sqlite3
import os
import glob
import time
import sys

try:
    import zstandard as zstd
    _dctx = zstd.ZstdDecompressor()

    def zde(c):
        if isinstance(c, (bytes, bytearray)):
            try:
                return _dctx.decompress(c, max_output_size=1 << 20).decode('utf-8', 'replace')
            except Exception:
                try:
                    return c.decode('utf-8', 'replace')
                except Exception:
                    return ""
        return str(c) if c is not None else ""
except Exception:
    def zde(c):
        return ""

ROOT = sys.argv[2] if len(sys.argv) > 2 else r".\decrypted"   # 离线解密产物目录(见 README 取证链说明)
mins = int(sys.argv[1]) if len(sys.argv) > 1 else 90
cutoff = int(time.time()) - mins * 60

hits = 0
for db in sorted(glob.glob(os.path.join(ROOT, 'message_*.db'))):
    try:
        con = sqlite3.connect(db)
        cur = con.cursor()
    except Exception:
        continue
    tabs = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'")]
    for t in tabs:
        try:
            rows = cur.execute(
                f"SELECT create_time, server_id, local_type, message_content FROM {t} "
                f"WHERE create_time > ? ORDER BY create_time DESC LIMIT 80", (cutoff,)).fetchall()
        except Exception:
            continue
        if rows:
            hits += 1
            print(f"\n### {os.path.basename(db)} :: {t}  (最近 {len(rows)} 行)")
            for ct, sid, lt, mc in reversed(rows):
                ts = time.strftime('%H:%M:%S', time.localtime(ct))
                txt = zde(mc).replace('\n', ' ')[:110]
                print(f"  [{ts}] type={lt:<6} sid={sid} | {txt}")
    con.close()

if not hits:
    print(f"最近 {mins} 分钟无消息行(或解密未刷新)")
print("\nDONE")
