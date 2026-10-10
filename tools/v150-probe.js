// =============================================================================
// v150-probe.js — 只读探针: 防撤回跳转点 r8 结构体检视 (Weixin 4.1.15.50)
// -----------------------------------------------------------------------------
// 目的: 补丁在站点写入 jmp->洞穴( add qword [r8+0x148],1 )。
//       .65 时代的 +0x148 由运行时 PoC 实证; 现版本升级后需复核该偏移。
//       本探针在"站点执行前"读取 r8/rsi/rdx 及其结构体, 全程只读, 不写任何内存。
// 站点 RVA = 0x39B4FD5 (file 0x39B43D5 + 0xC00; 由 scan-new-version.py 定位)
// 运行: 由 run-frida-probe.py 挂载, 用户触发一次"发消息→撤回"即可命中。
// =============================================================================
const SITE_RVA = 0x39B4FD5;

const mod = Process.findModuleByName('Weixin.dll');
if (!mod) {
    send('[ERR] 本进程未加载 Weixin.dll');
} else {
    const site = mod.base.add(SITE_RVA);
    send('[INIT] base=' + mod.base + '  site=' + site);
    Interceptor.attach(site, {
        onEnter() {
            const c = this.context;
            try {
                // 读三个候选寄存器在 +0x148 处的值(只读!)
                const vR8 = c.r8.add(0x148).readU64();
                const vRsi = c.rsi.add(0x148).readU64();
                send('[HIT] [r8+0x148]=0x' + vR8.toString(16) +
                     '  r8=' + c.r8 + '  rsi=' + c.rsi + '  rdx=' + c.rdx + '  rcx=' + c.rcx);
                send('[HIT] [rsi+0x148]=0x' + vRsi.toString(16));
                send('[DUMP r8+0x130]\n' + hexdump(c.r8.add(0x130), { length: 0x40, ansi: false }));
                send('[DUMP rsi+0x130]\n' + hexdump(c.rsi.add(0x130), { length: 0x40, ansi: false }));
            } catch (e) {
                send('[HIT] 读取失败: ' + e);
            }
        }
    });
}
