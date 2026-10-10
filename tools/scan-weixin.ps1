# =============================================================================
# scan-weixin.ps1 — 微信 Weixin.dll 防撤回特征码扫描器（只读，不写文件）
# -----------------------------------------------------------------------------
# 用途：对本机 Weixin.dll 执行多组特征码扫描，输出命中数/偏移，判断：
#   1) RevokeMsgPatcher 防撤回特征（4.1.12.0+ 开放区间）是否命中且唯一
#   2) 是否已打过补丁（用"补丁后特征"反查）
#   3) 多开特征是否命中
#   4) BetterWX "保留撤回提示" 特征 / RevokeHook 签名是否命中（均为旧版特征）
#
# 已验证基线（2026-10-09）：Weixin.dll 4.1.13.65（188.9MB）：
#   [RMP-A 防撤回]    命中 1 @ 文件偏移 0x241578D（RVA 0x241638D）→ 未打补丁
#   [RMP-MI 多开]     命中 1 @ 文件偏移 0x4996EDB
#   [BWX/RevokeHook]  0 命中（4.0.6/4.1.4 时代特征，对 4.1.13.65 已失效）
#
# 注意：本脚本为只读工具，打补丁请用 patch-weixin.ps1
# =============================================================================
[CmdletBinding()]
param(
    [string]$DllPath,                     # 指定 Weixin.dll；留空自动定位
    [ValidateRange(0, 1)]
    [int]$Tolerance = 0                   # 容差；超过 1 歧义暴增（安全线），禁止
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'shared-core.ps1')     # 共享核心：扫描内核 / 定位 / 十六进制工具

# ---------- 特征码定义 ----------
# Key 供程序引用；?? 为通配符（0x3F）
$PatternSets = @(
    @{ Key = 'RMP_A_SEARCH';  Name = 'RMP-A  防撤回(4.1.12.0+)'; Desc = 'RevokeMsgPatcher 防撤回主线特征';
       Search = '48 89 86 ?? ?? ?? ?? 4C 89 AD 08 02 00 00 4C 8D 05' },
    @{ Key = 'RMP_A_PATCHED'; Name = 'RMP-A* 防撤回已打标';      Desc = '防撤回补丁后的形态（用于识别已打补丁）';
       Search = '48 29 86 ?? ?? ?? ?? 4C 89 AD 08 02 00 00 4C 8D 05' },
    @{ Key = 'RMP_MI_SEARCH'; Name = 'RMP-MI 多开(4.1.12.0+)';   Desc = 'RevokeMsgPatcher 多开主线特征';
       Search = '89 C7 B9 02 00 00 00 E8 ?? ?? ?? ?? 81 FF B7 00 00 00 0F 85' },
    @{ Key = 'RMP_MI_PATCHED'; Name = 'RMP-MI* 多开已打标';      Desc = '多开补丁后的形态';
       Search = '89 C7 B9 02 00 00 00 E8 ?? ?? ?? ?? 81 FF B7 00 00 00 90 E9' },
    @{ Key = 'BWX_REVOKE';    Name = 'BWX-R 保留提示(4.0.6)';    Desc = 'BetterWX 跳过 DeleteMessage 特征（旧版）';
       Search = '48 8D 55 C0 45 31 C0 E8 ?? ?? ?? ?? 48 8B BD 48 04 00 00 48 85 FF' },
    @{ Key = 'BWX_NEWID';     Name = 'BWX-ID 新ID放行(4.0.6)';   Desc = 'BetterWX 允许新 SrvID 入库特征（旧版）';
       Search = '56 48 83 EC 30 48 89 D6 C6 44 24 20 00 E8 ?? ?? ?? ?? 48 89 F0 48 83 C4 30 5E C3' },
    @{ Key = 'RH_S1';         Name = 'RH-S1 RevokeHook(4.1.4+)'; Desc = 'RevokeHook Add2DB 函数签名（旧版）';
       Search = '48 83 EC ?? 4C ?? ?? 48 ?? ?? C6 44 24 ?? 00 4D ?? ?? 49 ?? ?? E8 ?? ?? ?? ?? 48 ?? ?? 48 83 C4 ??' },
    @{ Key = 'RH_S2';         Name = 'RH-S2 RevokeHook(4.1.4+)'; Desc = 'RevokeHook DeleteMessage 调用点签名（旧版）';
       Search = '48 8B 8D ?? ?? ?? ?? 48 8D 95 ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B 8D ?? ?? ?? ?? 48 8D ?? ?? 45 31 C0 E8 ?? ?? ?? ?? 48 8B ??' },
    @{ Key = 'TIP_SEARCH';    Name = 'TIP-A 撤回提示(未打)';     Desc = '撤回提示插入链 0x39A0D30 的"禁止新ID"形态';
       Search = '49 09 C0 C6 44 24 28 01 C6 44 24 20 00 48 89 F2 E8' },
    @{ Key = 'TIP_PATCHED';   Name = 'TIP-B 撤回提示(已打)';     Desc = '已放行新 SrvID 的形态（0x39A0D60 01）';
       Search = '49 09 C0 C6 44 24 28 01 C6 44 24 20 01 48 89 F2 E8' }
)

# ---------- 主流程 ----------
if (-not $DllPath) {
    $DllPath = Find-WeixinDll
    if (-not $DllPath) { throw '未找到 Weixin.dll，请用 -DllPath 指定' }
}
if (-not (Test-Path $DllPath)) { throw "文件不存在: $DllPath" }

$file = Get-Item $DllPath
Write-Host '=============================================='
Write-Host "目标: $($file.FullName)"
Write-Host "版本: $($file.VersionInfo.FileVersion)   大小: $([math]::Round($file.Length/1MB,1))MB"
Write-Host "容差: $Tolerance 字节   时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Host '=============================================='

Write-Host '读取文件到内存...' -NoNewline
$data = [System.IO.File]::ReadAllBytes($DllPath)
Write-Host " 完成 ($($data.Length) bytes)"

$results = @()
foreach ($ps in $PatternSets) {
    $bytes = Convert-HexToBytes $ps.Search
    $hits = [JuziPatScan]::Find($data, $bytes, [byte]0x3F, $Tolerance)
    $results += [PSCustomObject]@{
        Key    = $ps.Key
        特征   = $ps.Name
        命中数 = $hits.Count
        偏移   = (($hits | Select-Object -First 6 | ForEach-Object { '0x{0:X}' -f $_ }) -join ', ')
        说明   = $ps.Desc
    }
}

$results | Select-Object 特征, 命中数, 偏移, 说明 | Format-Table -AutoSize

# ---------- 结论 ----------
Write-Host '---------------- 结论 ----------------'
$getHits = { param($key) ($results | Where-Object Key -eq $key).命中数 }
$antiSearch  = & $getHits 'RMP_A_SEARCH'
$antiPatched = & $getHits 'RMP_A_PATCHED'
if ($antiPatched -gt 0) {
    Write-Host '[防撤回] 已打补丁（检测到补丁后特征）'
} elseif ($antiSearch -eq 1) {
    Write-Host '[防撤回] 未打补丁；特征唯一命中，可以直接打补丁'
} elseif ($antiSearch -gt 1) {
    Write-Host "[防撤回] 特征命中 $antiSearch 处，歧义！禁止自动打补丁"
} else {
    Write-Host '[防撤回] 特征未命中——可能是新版本或被其他工具修改过'
}
$miSearch  = & $getHits 'RMP_MI_SEARCH'
$miPatched = & $getHits 'RMP_MI_PATCHED'
if ($miPatched -gt 0) {
    Write-Host '[多开]   已打补丁（检测到补丁后特征）'
} else {
    Write-Host "[多开]   未打补丁；特征命中 $miSearch 处"
}
$tipSearch  = & $getHits 'TIP_SEARCH'
$tipPatched = & $getHits 'TIP_PATCHED'
if ($tipPatched -eq 1 -and $tipSearch -eq 0) {
    Write-Host '[撤回提示] 已打补丁（新 SrvID 放行）'
} elseif ($tipSearch -eq 1) {
    Write-Host '[撤回提示] 未打补丁；特征唯一命中，可打（patch-weixin.ps1 -IncludeRevokeTip）'
} else {
    Write-Host "[撤回提示] 特征状态异常（未打 $tipSearch / 已打 $tipPatched），需人工检查"
}
