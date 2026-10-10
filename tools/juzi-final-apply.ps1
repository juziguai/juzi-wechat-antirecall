# =============================================================================
# juzi-final-apply.ps1 — 微信防撤回(保留消息+撤回提示) 最终三补丁 [4.1.13.65]
# -----------------------------------------------------------------------------
# 适用: D:\Program Files (x86)\Weixin\4.1.13.65\Weixin.dll (Weixin 4.1.13.65)
# 验证: 2026-10-09/10 双账号实测 —— 群聊/私聊 均通过(消息保留+聊天内提示+会话通知)
#
# 三处补丁(缺一不可):
#   P1 跳过删除调用    file 0x17D3482: E8 A9 E0 FF FF  ->  90 90 90 90 90
#      (DelHelper 内 call DeleteMsgs, 防止原消息被删)
#   P2 允许新 SrvID    file 0x39A0164: 00  ->  01
#      (TipAddB 内 mov byte [rsp+0x20], imm; 允许提示写入用新 ID)
#   P3 SrvID 唯一化    file 0x39A0165: 48 89 F2 E8 D3 E0 F2 FF -> E9 .. 90 90 90
#      (跳转到代码洞穴: add qword [r8+0x148],1; mov rdx,rsi; call CoAddDB; jmp 回)
#      —— 提示消息的 srvid 默认 = 原消息 srvid 的拷贝, 与原消息去重冲突导致提示被丢弃;
#         +1 唯一化后提示写入成功(该偏移 0x148 由运行时 PoC 实证)
#      (洞穴 file 0x372F988, 56 字节 CC 填充区)
#
# 用法:
#   .\juzi-final-apply.ps1 status    # 只读: 校验三补丁/原版状态
#   .\juzi-final-apply.ps1 apply     # 打补丁(需微信已完全退出)
#   .\juzi-final-apply.ps1 restore   # 还原为原版(从 .h.bak)
# 安全: 写前逐字节核对, 写后复读校验, 原始备份 Weixin.dll.h.bak
# =============================================================================
param([ValidateSet('status', 'apply', 'restore')][string]$Action = 'status')
$ErrorActionPreference = 'Stop'
$dll = "D:\Program Files (x86)\Weixin\4.1.13.65\Weixin.dll"   # ← 按你的实际安装路径修改(历史脚本, 对应 4.1.13.65)

# ---- 补丁定义(file 偏移 = RVA - 0xC00) ----
$P1 = @{ Name = 'P1 跳过删除调用'; File = 0x17D3482; Orig = [byte[]](0xE8, 0xA9, 0xE0, 0xFF, 0xFF); New = [byte[]](0x90, 0x90, 0x90, 0x90, 0x90) }
$P2 = @{ Name = 'P2 允许新SrvID  '; File = 0x39A0164; Orig = [byte[]](0x00); New = [byte[]](0x01) }

# P3 动态计算(相对跳转)
$caveRva = 0x3730588; $siteRva = 0x39A0D65; $retRva = 0x39A0D6D; $coaddRva = 0x38CEE40
$relJmp = [BitConverter]::GetBytes([int32]($caveRva - ($siteRva + 5)))
$relCall = [BitConverter]::GetBytes([int32]($coaddRva - ($caveRva + 16)))
$relBack = [BitConverter]::GetBytes([int32]($retRva - ($caveRva + 21)))
function Join-Bytes([object[]]$parts) {
    $out = New-Object System.Collections.Generic.List[byte]
    foreach ($p in $parts) { foreach ($b in $p) { $out.Add([byte]$b) } }
    , $out.ToArray()
}
$P3SiteNew = Join-Bytes @(0xE9, $relJmp, 0x90, 0x90, 0x90)
$P3CaveNew = Join-Bytes @(0x49, 0x83, 0x80, ([BitConverter]::GetBytes([int32]0x148)), 0x01, 0x48, 0x89, 0xF2, 0xE8, $relCall, 0xE9, $relBack)
$P3SiteOrig = [byte[]](0x48, 0x89, 0xF2, 0xE8, 0xD3, 0xE0, 0xF2, 0xFF)

function Get-Bytes([System.IO.FileStream]$fs, [int64]$off, [int]$n) {
    $fs.Seek($off, 'Begin') | Out-Null
    $b = New-Object byte[] $n
    [void]$fs.Read($b, 0, $n)
    , $b
}
function Test-Eq([byte[]]$a, [byte[]]$b) {
    if ($a.Length -ne $b.Length) { return $false }
    for ($i = 0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
    return $true
}

if ($Action -eq 'status') {
    $fs = [System.IO.File]::Open($dll, 'Open', 'Read', 'ReadWrite')
    try {
        $r1 = Test-Eq (Get-Bytes $fs $P1.File 5) $P1.New
        $r2 = Test-Eq (Get-Bytes $fs $P2.File 1) $P2.New
        $r3 = Test-Eq (Get-Bytes $fs 0x39A0165 8) $P3SiteNew
        $cave = Get-Bytes $fs 0x372F988 $P3CaveNew.Length
        $r3c = Test-Eq $cave $P3CaveNew
        Write-Host ("P1 跳过删除   : " + $(if ($r1) { '已打' } else { '未打' }))
        Write-Host ("P2 新SrvID    : " + $(if ($r2) { '已打' } else { '未打' }))
        Write-Host ("P3 提示唯一化 : " + $(if ($r3 -and $r3c) { '已打' } else { '未打' }))
        if ($r1 -and $r2 -and $r3 -and $r3c) { Write-Host '=> 完整防撤回已生效' }
    } finally { $fs.Dispose() }
    return
}

if ($Action -eq 'apply') {
    $p = @(Get-Process -Name 'Weixin' -ErrorAction SilentlyContinue)
    if ($p.Count -gt 0) { throw "微信仍在运行（$($p.Count) 进程），请先完全退出" }
    if (-not (Test-Path "$dll.h.bak")) { throw ".h.bak 原版备份不存在" }
    $fs = [System.IO.File]::Open($dll, 'Open', 'ReadWrite', 'None')
    try {
        # 校验当前 = 原版(或有部分已打)
        $c1 = Get-Bytes $fs $P1.File 5
        $c2 = Get-Bytes $fs $P2.File 1
        $c3 = Get-Bytes $fs 0x39A0165 8
        $cc = Get-Bytes $fs 0x372F988 $P3CaveNew.Length

        if (-not (Test-Eq $c1 $P1.Orig) -and -not (Test-Eq $c1 $P1.New)) { throw "P1 位置字节异常: $($c1 | ForEach-Object { '{0:X2}' -f $_ })" }
        if (-not (Test-Eq $c2 $P2.Orig) -and -not (Test-Eq $c2 $P2.New)) { throw "P2 位置字节异常" }
        if (-not (Test-Eq $c3 $P3SiteOrig) -and -not (Test-Eq $c3 $P3SiteNew)) { throw "P3 调用点字节异常: $($c3 | ForEach-Object { '{0:X2}' -f $_ })" }
        if (-not (Test-Eq $cc $P3CaveNew)) {
            if (($cc | Where-Object { $_ -ne 0xCC })) { throw "P3 洞穴区非 CC 填充, 拒绝写入" }
        }

        # P1
        if (-not (Test-Eq $c1 $P1.New)) { $fs.Seek($P1.File, 'Begin') | Out-Null; $fs.Write($P1.New, 0, 5); Write-Host 'P1 已写入' } else { Write-Host 'P1 已是最新' }
        # P2
        if (-not (Test-Eq $c2 $P2.New)) { $fs.Seek($P2.File, 'Begin') | Out-Null; $fs.Write($P2.New, 0, 1); Write-Host 'P2 已写入' } else { Write-Host 'P2 已是最新' }
        # P3
        if (-not (Test-Eq $c3 $P3SiteNew)) { $fs.Seek(0x39A0165, 'Begin') | Out-Null; $fs.Write($P3SiteNew, 0, 8); Write-Host 'P3 调用点已写入' } else { Write-Host 'P3 调用点已是最新' }
        if (-not (Test-Eq $cc $P3CaveNew)) { $fs.Seek(0x372F988, 'Begin') | Out-Null; $fs.Write($P3CaveNew, 0, $P3CaveNew.Length); Write-Host 'P3 洞穴已写入' }
        $fs.Flush($true)

        # 复读校验
        $ok = (Test-Eq (Get-Bytes $fs $P1.File 5) $P1.New) -and (Test-Eq (Get-Bytes $fs $P2.File 1) $P2.New) -and (Test-Eq (Get-Bytes $fs 0x39A0165 8) $P3SiteNew) -and (Test-Eq (Get-Bytes $fs 0x372F988 $P3CaveNew.Length) $P3CaveNew)
        Write-Host ("全部写入复读校验: " + $(if ($ok) { 'OK ✅' } else { '失败 ❌' }))
        $log = (Join-Path $PSScriptRoot '..\logs\patch-log.txt')
        Add-Content -Path $log -Value ("[{0}] FINAL-APPLY 三补丁 ok={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $ok) -Encoding UTF8
    } finally { $fs.Dispose() }
    return
}

if ($Action -eq 'restore') {
    $p = @(Get-Process -Name 'Weixin' -ErrorAction SilentlyContinue)
    if ($p.Count -gt 0) { throw "微信仍在运行，请先完全退出" }
    $bak = "$dll.h.bak"
    $fs = [System.IO.File]::Open($dll, 'Open', 'ReadWrite', 'None')
    $fb = [System.IO.File]::Open($bak, 'Open', 'Read', 'ReadWrite')
    try {
        foreach ($r in @(@($P1.File, 5), @(0x39A0165, 8), @(0x372F988, $P3CaveNew.Length), @($P2.File, 1))) {
            $fb.Seek($r[0], 'Begin') | Out-Null
            $b = New-Object byte[] $r[1]
            [void]$fb.Read($b, 0, $r[1])
            $fs.Seek($r[0], 'Begin') | Out-Null
            $fs.Write($b, 0, $r[1])
        }
        $fs.Flush($true)
        Write-Host '已从 .h.bak 还原三处位置'
        $log = (Join-Path $PSScriptRoot '..\logs\patch-log.txt')
        Add-Content -Path $log -Value ("[{0}] FINAL-RESTORE ok=True" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -Encoding UTF8
    } finally { $fs.Dispose(); $fb.Dispose() }
    return
}
