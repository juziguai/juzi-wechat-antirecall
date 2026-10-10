# =============================================================================
# shared-core.ps1 — juzi-wechat-antirecall 共享核心库
# -----------------------------------------------------------------------------
# 被 scan-weixin.ps1 / patch-weixin.ps1 共用（dot-source 方式加载）：
#   - Convert-HexToBytes   特征字符串 → byte[]（?? = 0x3F 通配符）
#   - Find-WeixinDll       自动定位 Weixin.dll（优先 D 盘固定安装路径）
#   - Get-WeixinProcesses  获取微信相关进程（Weixin.exe / WeChat.exe 等）
#   - Get-FileSha256       大文件 SHA256（分块流式，避免整读两份内存）
#   - C# 扫描内核 JuziPatScan.Find（anchor 加速 + 通配符 + 容差匹配）
# =============================================================================

$ErrorActionPreference = 'Stop'

# ---------- 十六进制 → 字节数组 ----------
function Convert-HexToBytes([string]$hex) {
    # '??' → 0x3F（沿用 RevokeMsgPatcher 的通配符约定）
    # 注意：PowerShell 会把单元素数组打散，用前置逗号强制保持 byte[]
    $parts = $hex.Trim() -split '\s+'
    $bytes = foreach ($p in $parts) {
        if ($p -eq '??' -or $p -eq '?') { [byte]0x3F } else { [Convert]::ToByte($p, 16) }
    }
    return ,[byte[]]$bytes
}

# ---------- 自动定位 Weixin.dll ----------
function Find-WeixinDll {
    # 4.x 布局：安装根目录下有版本子目录（如 4.1.13.65\Weixin.dll）
    # 也兼容"同层布局"（Weixin.dll 直接放在根目录）
    $roots = @('D:\Program Files (x86)\Weixin', 'D:\Program Files\Weixin',
               'D:\Weixin', 'C:\Program Files\Weixin', 'C:\Program Files (x86)\Weixin')
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($root in $roots) {
        if (Test-Path $root) {
            Get-ChildItem $root -Filter 'Weixin.dll' -Recurse -ErrorAction SilentlyContinue |
                ForEach-Object { $candidates.Add($_.FullName) }
        }
    }
    if ($candidates.Count -eq 0) { return $null }
    # 多个候选 → 取路径排序最大的（版本子目录名越大 = 版本越新）
    return ($candidates | Sort-Object -Descending | Select-Object -First 1)
}

# ---------- 微信进程检查 ----------
function Get-WeixinProcesses {
    # 返回微信主进程列表（Weixin.exe=4.x / WeChat.exe=3.x）
    # crashpad/update 等辅助进程单独列出，不属于"阻止打补丁"的判定主体
    $main = Get-Process -Name 'Weixin', 'WeChat' -ErrorAction SilentlyContinue
    return @($main)
}

# ---------- SHA256（流式） ----------
function Get-FileSha256([string]$path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($path)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([BitConverter]::ToString($hash) -replace '-', '').ToLower()
        } finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}

# ---------- C# 扫描内核 ----------
# 匹配逻辑：取最长固定段（anchor）做整型 IndexOf 加速，再逐字节核对（跳过通配符）
# maxMismatch：容差（允许几个非通配符字节不匹配）——生产使用必须为 0
if (-not ('JuziPatScan' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
public static class JuziPatScan {
    public static List<long> Find(byte[] data, byte[] pat, byte wild, int maxMismatch) {
        var res = new List<long>();
        int plen = pat.Length;
        // 找最长固定段（anchor）：先定位 anchor 首字节，再核对全串
        int bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
        for (int i = 0; i < plen; i++) {
            if (pat[i] != wild) {
                if (curLen == 0) curStart = i;
                curLen++;
                if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
            } else { curLen = 0; curStart = -1; }
        }
        if (bestLen == 0) return res; // 全通配符，无意义
        byte firstB = pat[bestStart];
        long limit = data.Length - plen;
        int start = 0;
        while (start <= limit) {
            int idx = data.AsSpan(start).IndexOf(firstB);
            if (idx < 0) break;
            long pos = start + idx - bestStart;
            if (pos >= 0 && pos <= limit) {
                int mism = 0; bool ok = true;
                for (int j = 0; j < plen; j++) {
                    if (pat[j] == wild) continue;
                    if (data[pos + j] != pat[j]) { mism++; if (mism > maxMismatch) { ok = false; break; } }
                }
                if (ok) res.Add(pos);
            }
            start = start + idx + 1;
        }
        return res;
    }
}
'@
}
