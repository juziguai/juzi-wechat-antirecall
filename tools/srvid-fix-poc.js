// srvid-fix-poc.js — 【PoC】在"提示写入"路径把 srvid 改为新值(打破与原消息的 ID 冲突)
// -----------------------------------------------------------------------------
// 依据: RevokeHook(v4.x) 的 Add2DB 处理——对 TipAddB 写入的提示消息, 将结构体中的
//       SrvID 覆写为一个"新的正数"(其用 md5(时间+盐) 生成; 本 PoC 先用 orig+1 验证机理):
//   1) 只拦截 returnAddress == 0x39A0D6D (TipAddB 内的 CoAddDB 调用点) 的调用
//   2) 要求 arg5(允许新ID标志)==1 (当前补丁态已具备)
//   3) 按 RevokeHook 的 FindSrvId 启发式在 r8 结构体前 0x1000 字节中扫描 SrvID:
//      条件: [14]==0 && [15]==0 且 [12]/[13] 不同时为零 且 前14字节全非零
//   4) 命中后 +1 写回 (原消息保留占着旧 ID, 提示改用相邻空闲 ID)
// 用途: 验证"群聊提示写入被 ID 冲突拒绝"的假设; 成功后转静态化
'use strict';

const m = Process.findModuleByName('Weixin.dll');
if (!m) {
    console.log('ERROR: Weixin.dll not found');
} else {
    const base = m.base;
    const CoAddDB = base.add(0x38CEE40);
    const FROM_TIPADDB = base.add(0x39A0D6D);
    console.log('srvid-fix PoC ready @ ' + new Date().toISOString() + ' base=' + base);

    Interceptor.attach(CoAddDB, {
        onEnter: function () {
            try {
                // 仅处理 TipAddB 内的调用(链路B提示写入)
                if (!this.returnAddress.equals(FROM_TIPADDB)) return;
                const arg5 = this.context.rsp.add(0x28).readU8();
                console.log('[' + Date.now() + '] [hit] TipAddB->CoAddDB arg5=' + arg5 +
                            ' r8=' + this.context.r8);
                if (arg5 !== 1) return;

                const r8 = this.context.r8;
                for (let off = 0; off + 16 <= 0x1000; off += 8) {
                    const p = r8.add(off);
                    const u = new Uint8Array(p.readByteArray(16));
                    if (u[14] !== 0 || u[15] !== 0) continue;
                    if (u[12] === 0 && u[13] === 0) continue;
                    let nz = true;
                    for (let i = 0; i < 14; i++) { if (u[i] === 0) { nz = false; break; } }
                    if (!nz) continue;
                    const oldv = p.readU64();
                    const newv = oldv.add(1);
                    p.writeU64(newv);
                    console.log('[' + Date.now() + '] [srvid] off=0x' + off.toString(16) +
                                ' old=' + oldv + ' new=' + newv);
                    return;
                }
                console.log('[' + Date.now() + '] [srvid] NOT FOUND in first 0x1000 bytes');
            } catch (e) {
                console.log('[err] ' + e);
            }
        }
    });
}
