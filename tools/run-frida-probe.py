# -*- coding: utf-8 -*-
"""
run-frida-probe.py — Frida 只读探针运行器
用法: python run-frida-probe.py <probe.js> [等待秒数, 默认120]

行为:
  1) 枚举所有 Weixin 进程, 找出加载了 Weixin.dll 的那个(主进程)
  2) 挂载探针 js, 等待首个 [HIT] (用户触发"发消息→撤回")
  3) 命中后 +2 秒自动退出并 detach
仅注入 + 读取寄存器/内存, 不修改目标进程任何数据。
"""
import sys
import time

import frida


def main():
    js_path = sys.argv[1]
    wait_s = int(sys.argv[2]) if len(sys.argv) > 2 else 120
    js = open(js_path, encoding='utf-8').read()

    dev = frida.get_local_device()
    # 注意: frida 在 Windows 上返回的进程名带扩展名(如 "Weixin.exe"), 两种都要匹配
    cands = [p for p in dev.enumerate_processes() if p.name.lower() in ('weixin', 'weixin.exe')]
    print('[probe] Weixin 进程: %s' % [(p.pid, p.name) for p in cands], flush=True)

    target = None
    for p in cands:
        try:
            s = dev.attach(p.pid)
            probe = s.create_script('send(Process.findModuleByName("Weixin.dll") ? "yes" : "no");')
            found = {}
            probe.on('message', lambda m, d: found.setdefault('v', m.get('payload')))
            probe.load()
            time.sleep(0.6)
            s.detach()
            if found.get('v') == 'yes':
                target = p.pid
                print('[probe] 目标 = pid %d (加载了 Weixin.dll)' % p.pid, flush=True)
                break
        except Exception as e:
            print('[probe] pid %d 探测失败: %s' % (p.pid, e), flush=True)

    if target is None:
        print('[probe] 未找到加载 Weixin.dll 的进程', flush=True)
        sys.exit(2)

    session = dev.attach(target)
    script = session.create_script(js)
    hits = []

    def on_message(m, d):
        if m.get('type') == 'send':
            payload = str(m.get('payload'))
            print(payload, flush=True)
            hits.append(payload)

    script.on('message', on_message)
    script.load()
    print('[probe] 已挂载, 等待撤回触发 (%ds 超时)...' % wait_s, flush=True)

    t0 = time.time()
    while time.time() - t0 < wait_s and not any(h.startswith('[HIT]') for h in hits):
        time.sleep(0.3)
    if any(h.startswith('[HIT]') for h in hits):
        time.sleep(2)  # 等余下日志落完
    print('[probe] 结束, 命中 %d 次' % sum(1 for h in hits if h.startswith('[HIT]')), flush=True)
    try:
        session.detach()
    except Exception:
        pass


if __name__ == '__main__':
    main()
