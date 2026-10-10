# =============================================================================
# Juzi·微信防撤回 v1.1 —— 一键安装/卸载工具
# -----------------------------------------------------------------------------
# 功能: 对方撤回消息后, 本地保留原消息 + 聊天内显示"对方撤回了一条消息"提示
# 适用: Weixin 4.1.15.50 / 4.1.15.13 / 4.1.13.65 (Windows PC版, 均经副本试打验证)
# 原理: 对 Weixin.dll 打三处静态补丁:
#   P1 跳过删除调用      —— 保住原消息
#   P2 允许新 SrvID 标志 —— 放行提示写入
#   P3 提示 SrvID 唯一化 —— 提示默认复制原消息 SrvID 会被去重拒写, +1 唯一化后成功
#       (代码洞穴跳转实现, 详见 README.md)
#
# 用法:
#   双击 "一键安装防撤回.bat"           → 图形界面
#   命令行: powershell -File JuziWeChatAntiRecall.ps1 -Cli -Action status|install|uninstall [-DllPath x:\...\Weixin.dll]
#
# 安全: 打补丁前自动完整备份(<dll>.juzi.bak) + 写入还原记录(<dll>.juzi.record.json);
#       所有写入前逐字节校验, 写入后复读校验; 卸载优先用还原记录, 其次完整备份。
# =============================================================================
param(
    [switch]$Cli,
    [ValidateSet('status', 'install', 'uninstall')][string]$Action = 'status',
    [string]$DllPath = '',
    [switch]$Pause            # 提权链专用: 操作完成后等待回车再关窗(仅 UAC 重开的实例携带, 保证用户能看清结果)
)

$ErrorActionPreference = 'Stop'
$SCRIPT_VERSION = '1.1'
# 已验证适配版本清单(定版特征码两态唯一 + 副本试打/回滚逐字节一致)
#   4.1.15.50: 2026-10-10 双账号实测 + DB 层证据(原消息保留 + 提示行 sid=原消息+1)
#   4.1.15.13: 2026-10-10 副本试打通过
#   4.1.13.65: 2026-10-09 双账号实测(历史版本)
$SUPPORTED_DLL_VERSIONS = @('4.1.13.65', '4.1.15.13', '4.1.15.50')

# ---- 还原记录外置备份(微信升级会清空旧版本目录, 连 .juzi.bak/记录一起没) ----
# 记录 json 仅几 KB: 外置一份, 目录被清后仍能"按记录"逐字节还原(记录内含全部原始字节)
$EXT_BACKUP_DIR = Join-Path $env:LOCALAPPDATA 'JuziWeChatAntiRecall'
function Get-RecordKey([string]$dll) {
    $md5 = [System.Security.Cryptography.MD5]::Create()
    $bytes = $md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($dll.ToLowerInvariant()))
    ($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ''
}

# ---- 定版特征码(2026-10-10 于 4.1.13.65 全库验证: 原版/已补丁 两态均唯一命中) ----
# 尾部/中部通配: 兼容"已打补丁"状态(补丁会改写 call 等字节, 模式仍可定位)
$P1_PATTERN = '4C 8D 85 ?? ?? ?? ?? 48 89 F1 48 89 C2 41 89 D9 ??'   # 命中处 +16 = call(5B) → 置 90*5
$P2_PATTERN = 'C6 44 24 28 01 C6 44 24 20 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 89 F0'  # +9=flag位; +10 起 8B = P3 调用点
$P3_PAYLOAD_PATTERN = '49 83 80 48 01 00 00 01 48 89 F2 E8'   # 跳板体签名(已补丁态反查真实洞穴用)
$CAVE_MIN_RUN = 56          # 洞穴要求: .text 内首个 >=56 字节 CC 连续段(4.1.13.65 实测 = 0x372F988)

# =============================== C# 核心 =====================================
$CS = @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
public class JuziCore {
    public static long TX_RAW, TX_SIZE, TX_VA;
    // 解析 PE, 定位 .text 段(天然防呆: 若目标文件非 PE 直接失败)
    public static bool InitPE(string path) {
        var b = File.ReadAllBytes(path);
        if (b.Length < 0x100) return false;
        int pe = BitConverter.ToInt32(b, 0x3C);
        if (pe <= 0 || pe + 24 > b.Length || b[pe] != 0x50 || b[pe+1] != 0x45) return false;
        int nsec = BitConverter.ToInt16(b, pe + 6);
        int optSize = BitConverter.ToInt16(b, pe + 20);
        int secOff = pe + 24 + optSize;
        for (int s = 0; s < nsec; s++) {
            int o = secOff + s * 40;
            if (o + 40 > b.Length) break;
            string name = Encoding.ASCII.GetString(b, o, 8).TrimEnd('\0');
            if (name == ".text") {
                TX_VA = BitConverter.ToUInt32(b, o + 12);
                TX_SIZE = BitConverter.ToUInt32(b, o + 16);
                TX_RAW = BitConverter.ToUInt32(b, o + 20);
                return true;
            }
        }
        return false;
    }
    // 带通配的特征码扫描(仅在指定区间; C# 原生速度 ~秒级/200MB)
    public static List<long> FindPat(string path, byte[] pat, byte[] mask, long from, long to) {
        var data = File.ReadAllBytes(path);
        var res = new List<long>();
        long end = Math.Min(to, data.LongLength);
        long m = pat.LongLength;
        for (long i = from; i + m <= end; i++) {
            if (data[i] != pat[0]) continue;
            bool ok = true;
            for (long j = 1; j < m; j++) {
                if (mask[j] != 0 && data[i + j] != pat[j]) { ok = false; break; }
            }
            if (ok) res.Add(i);
        }
        return res;
    }
    // 在 .text 内找 >=run 字节的 CC 连续段(首个)
    public static long FindCave(string path, int run) {
        var data = File.ReadAllBytes(path);
        long end = Math.Min(TX_RAW + TX_SIZE, data.LongLength);
        int cnt = 0;
        for (long i = TX_RAW; i < end; i++) {
            if (data[i] == 0xCC) { cnt++; if (cnt >= run) return i - run + 1; }
            else cnt = 0;
        }
        return -1;
    }
    public static byte[] Read(string path, long off, int n) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
            fs.Seek(off, SeekOrigin.Begin);
            var b = new byte[n]; int r = 0;
            while (r < n) { int k = fs.Read(b, r, n - r); if (k <= 0) break; r += k; }
            return b;
        }
    }
    public static void Write(string path, long off, byte[] b) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
            fs.Seek(off, SeekOrigin.Begin);
            fs.Write(b, 0, b.Length);
            fs.Flush(true);
        }
    }
    public static string Hex(byte[] b) { var sb = new StringBuilder(); foreach (var x in b) sb.Append(x.ToString("X2")); return sb.ToString(); }
}
'@
if (-not ('JuziCore' -as [type])) { Add-Type -TypeDefinition $CS }

# =============================== 基础工具 ====================================
function Write-Log([string]$msg, [string]$color = '') {
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
    if ($script:LogBox) {
        $script:LogBox.AppendText($line + "`r`n")
        $script:LogBox.SelectionStart = $script:LogBox.TextLength
        $script:LogBox.ScrollToCaret()
        [System.Windows.Forms.Application]::DoEvents()
    } else {
        Write-Host $line
    }
}

function Convert-Pattern([string]$s) {
    $toks = $s.Trim() -split '\s+'
    $pat = New-Object System.Collections.Generic.List[byte]
    $mask = New-Object System.Collections.Generic.List[byte]
    foreach ($t in $toks) {
        if ($t -eq '??') { $pat.Add(0); $mask.Add(0) }
        else { $pat.Add([Convert]::ToByte($t, 16)); $mask.Add(0xFF) }
    }
    @($pat.ToArray(), $mask.ToArray())
}
$P1 = Convert-Pattern $P1_PATTERN
$P2 = Convert-Pattern $P2_PATTERN
$P3P = Convert-Pattern $P3_PAYLOAD_PATTERN

function Get-FileHex([string]$path, [long]$off, [int]$n) { [JuziCore]::Hex([JuziCore]::Read($path, $off, $n)) }

# ---- 自动定位微信 Weixin.dll ----
function Find-WeixinDll {
    # 0) 最准确: 运行中的微信进程"已加载"的 Weixin.dll
    #    (微信升级后同时存在多个版本目录时, 这个指向的才是真正在跑的版本)
    $loaded = @()
    Get-Process Weixin -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Modules | Where-Object { $_.ModuleName -eq 'Weixin.dll' } | ForEach-Object { if ($_.FileName) { $loaded += $_.FileName } } } catch { }
    }
    $loaded = @($loaded | Select-Object -Unique | Where-Object { Test-Path $_ })
    if ($loaded.Count -gt 0) { return $loaded[0] }

    $exeCands = @()
    # 1) 运行中的进程
    Get-Process Weixin -ErrorAction SilentlyContinue | ForEach-Object { try { if ($_.Path) { $exeCands += $_.Path } } catch { } }
    Get-CimInstance Win32_Process -Filter "Name='Weixin.exe'" -ErrorAction SilentlyContinue | ForEach-Object { if ($_.ExecutablePath) { $exeCands += $_.ExecutablePath } }
    # 2) 注册表卸载键
    foreach ($root in @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        Get-ItemProperty $root -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match '^微信$|Weixin' } |
            ForEach-Object { if ($_.InstallLocation -and (Test-Path $_.InstallLocation)) { $exeCands += (Join-Path $_.InstallLocation 'Weixin.exe') } }
    }
    # 3) 常见安装目录
    $dirs = @()
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($pf) { $dirs += (Join-Path $pf 'Tencent\Weixin'); $dirs += (Join-Path $pf 'Weixin') }
    }
    foreach ($drv in (@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DeviceID))) {
        $r = ($drv + '\')
        $dirs += ($r + 'Program Files\Tencent\Weixin'); $dirs += ($r + 'Program Files (x86)\Tencent\Weixin')
        $dirs += ($r + 'Program Files\Weixin'); $dirs += ($r + 'Program Files (x86)\Weixin')
    }
    foreach ($d in ($dirs | Select-Object -Unique)) {
        if (Test-Path $d) { $exeCands += (Join-Path $d 'Weixin.exe') }
    }
    # 汇总: 取每个 exe 所在目录下的 "版本子目录\Weixin.dll", 选版本号最高者
    $dlls = @()
    foreach ($exe in ($exeCands | Select-Object -Unique)) {
        if ($exe -and (Test-Path $exe)) {
            $base = Split-Path $exe -Parent
            $sub = Get-ChildItem -Path $base -Directory -ErrorAction SilentlyContinue
            foreach ($s in $sub) {
                $d = Join-Path $s.FullName 'Weixin.dll'
                if (Test-Path $d) { $dlls += $d }
            }
            $d2 = Join-Path $base 'Weixin.dll'
            if (Test-Path $d2) { $dlls += $d2 }
        }
    }
    $dlls = $dlls | Select-Object -Unique
    if (-not $dlls) { return $null }
    # 1) 优先"已适配版本"(支持清单内, 取最高); 2) 否则全量里按版本号取最高
    $pool = @($dlls | Where-Object { $dd = $_; @($SUPPORTED_DLL_VERSIONS | Where-Object { $dd -match [regex]::Escape($_) }).Count -gt 0 })
    if ($pool.Count -eq 0) { $pool = $dlls }
    $verSort = $pool | Sort-Object { try { [version]((Split-Path (Split-Path $_ -Parent) -Leaf)) } catch { [version]'0.0.0' } } -Descending
    return ($verSort | Select-Object -First 1)
}

# ---- 版本号(优先文件版本; 兜底目录名) ----
function Get-DllVersion([string]$dll) {
    $v = ''
    try { $v = (Get-Item $dll).VersionInfo.FileVersion } catch { }
    $folderVer = (Split-Path (Split-Path $dll -Parent) -Leaf)
    if ($folderVer -match '^\d+\.\d+') { return $folderVer }
    if ($v) { return ($v -split '\s+')[0] }
    return '未知'
}

# ---- 定位补丁点(返回哈希表; 任一步失败抛异常) ----
function Resolve-PatchSites([string]$dll) {
    if (-not [JuziCore]::InitPE($dll)) { throw "无法解析 PE 头, 文件不是有效的 Weixin.dll" }
    $from = [JuziCore]::TX_RAW; $to = [long]([JuziCore]::TX_RAW + [JuziCore]::TX_SIZE)

    $h1 = [JuziCore]::FindPat($dll, $P1[0], $P1[1], $from, $to)
    if ($h1.Count -ne 1) { throw ("特征码 P1 命中 {0} 处(应为 1 处), 当前版本可能不受支持, 已中止" -f $h1.Count) }
    $h2 = [JuziCore]::FindPat($dll, $P2[0], $P2[1], $from, $to)
    if ($h2.Count -ne 1) { throw ("特征码 P2 命中 {0} 处(应为 1 处), 当前版本可能不受支持, 已中止" -f $h2.Count) }

    $p1Call = [long]$h1[0] + 16          # call DeleteMsgs (E8 rel32, 5B)
    $p2Flag = [long]$h2[0] + 9           # mov byte [rsp+0x20], imm (1B)
    $p3Site = [long]$h2[0] + 10          # 48 89 F2 E8 rel32 (8B)
    $coaddOff = [long]$h2[0] + 13        # call CoAddDB 的 E8(原版) / E9(已补丁)

    # 洞穴定位与 CoAddDB 推导(区分两态; 同段内 RVA 差 = 文件偏移差, rel32 直接按文件偏移算):
    #   原版态  -> 洞穴 = .text 内首个 >=56B CC 段; CoAddDB 从调用点 E8 rel32 直接算
    #   已补丁态 -> 洞穴 = 按跳板体签名反查(原 CC 段已被跳板占用, 不能再靠首段扫描);
    #               CoAddDB 从洞穴内(洞穴+11)的 E8 rel32 反推
    $siteOp = [JuziCore]::Read($dll, $p3Site, 1)[0]
    $cave = -1
    $coaddFile = 0
    if ($siteOp -eq 0x48) {
        $cave = [JuziCore]::FindCave($dll, $CAVE_MIN_RUN)
        if ($cave -lt 0) { throw "未找到可用的代码洞穴(CC 填充区), 已中止" }
        $coaddFile = ($coaddOff + 5) + [BitConverter]::ToInt32([JuziCore]::Read($dll, $coaddOff + 1, 4), 0)
    } elseif ($siteOp -eq 0xE9) {
        $ph = [JuziCore]::FindPat($dll, $P3P[0], $P3P[1], $from, $to)
        if ($ph.Count -ne 1) { throw ("跳板签名命中 {0} 处(应为 1 处), 文件状态异常, 已中止" -f $ph.Count) }
        $cave = [long]$ph[0]
        $caveCallOff = $cave + 11
        if ([JuziCore]::Read($dll, $caveCallOff, 1)[0] -eq 0xE8) {
            $coaddFile = ($caveCallOff + 5) + [BitConverter]::ToInt32([JuziCore]::Read($dll, $caveCallOff + 1, 4), 0)
        }
    } else { throw ("P3 站点字节异常(0x{0:X2}), 已中止" -f $siteOp) }
    if ($coaddFile -ne 0 -and ($coaddFile -lt $from -or $coaddFile -ge $to)) { throw "CoAddDB 目标地址异常, 已中止" }

    @{
        P1Call   = $p1Call
        P2Flag   = $p2Flag
        P3Site   = $p3Site
        CoAddDb  = $coaddFile
        Cave     = $cave
        RetPoint = $p3Site + 8
    }
}

# ---- 读取当前补丁状态 ----
function Get-PatchState([string]$dll) {
    $sites = Resolve-PatchSites $dll
    $p1 = [JuziCore]::Read($dll, $sites.P1Call, 5)
    $p2 = [JuziCore]::Read($dll, $sites.P2Flag, 1)
    $p3 = [JuziCore]::Read($dll, $sites.P3Site, 8)
    $isP1 = ($p1 | Where-Object { $_ -ne 0x90 } | Measure-Object).Count -eq 0
    $isP2 = ($p2[0] -eq 0x01)
    $isP3 = ($p3[0] -eq 0xE9 -and $p3[5] -eq 0x90 -and $p3[6] -eq 0x90 -and $p3[7] -eq 0x90)
    $all = $isP1 -and $isP2 -and $isP3
    $none = (-not $isP1) -and (-not $isP2) -and (-not $isP3)
    @{
        Sites = $sites; P1 = $isP1; P2 = $isP2; P3 = $isP3
        State = $(if ($all) { 'patched' } elseif ($none) { 'clean' } else { 'mixed' })
    }
}

# ---- 申请写权限(检测文件锁/权限, 返回错误信息或 $null) ----
function Test-WriteAccess([string]$dll) {
    try {
        $fs = [System.IO.File]::Open($dll, 'Open', 'ReadWrite', 'None')
        $fs.Dispose()
        return $null
    } catch [System.UnauthorizedAccessException] {
        return 'need-admin'
    } catch [System.IO.IOException] {
        return 'locked'
    } catch {
        return $_.Exception.Message
    }
}

# 以管理员身份重开一个"一次性"实例执行指定操作(批准即执行, 不做常驻管理员会话)
#   参数必须显式传入: 提权实例不继承当前会话变量, 沿用默认值会导致提权后什么也不做
#   $ElevAction: 要在提权实例中执行的动作(仅 install/uninstall 会走到这里)
#   $Dll:        目标 DLL 绝对路径(避免提权实例重新探测到其他文件)
#   提权实例带 -Pause: 完成后停住等回车, 用户能看到完整结果再关窗
function Invoke-Elevate([string]$ElevAction, [string]$Dll) {
    $argLine = ('-NoProfile -ExecutionPolicy Bypass -STA -File "{0}" -Cli -Action {1} -DllPath "{2}" -Pause' -f $PSCommandPath, $ElevAction, $Dll)
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argLine
}

# ---- 安装补丁 ----
function Install-Patch([string]$dll) {
    $state = Get-PatchState $dll
    if ($state.State -eq 'patched') { Write-Log '补丁已安装, 无需重复操作'; return $true }

    # 备份(仅当当前为原始状态且无备份时)
    $bak = "$dll.juzi.bak"
    if (-not (Test-Path $bak)) {
        if ($state.State -eq 'clean') {
            Write-Log '正在创建完整备份(...juzi.bak, 约190MB)...'
            Copy-Item $dll $bak -Force
        } else {
            Write-Log '警告: 当前为混合状态且无备份, 跳过备份(仅写还原记录)'
        }
    }

    $sites = $state.Sites
    # 记录原始字节(卸载依据)
    $orig = @{
        p1   = Get-FileHex $dll $sites.P1Call 5
        p2   = Get-FileHex $dll $sites.P2Flag 1
        p3   = Get-FileHex $dll $sites.P3Site 8
        cave = Get-FileHex $dll $sites.Cave $CAVE_MIN_RUN
    }
    $record = @{
        tool = 'JuziWeChatAntiRecall'; tool_version = $SCRIPT_VERSION
        dll_version = (Get-DllVersion $dll); installed_at = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        sites = @{ p1_call = $sites.P1Call; p2_flag = $sites.P2Flag; p3_site = $sites.P3Site; cave = $sites.Cave; coadd = $sites.CoAddDb }
        orig  = $orig
    }
    $record | ConvertTo-Json -Depth 6 | Set-Content "$dll.juzi.record.json" -Encoding UTF8
    # 外置副本(保底): 微信升级会整目录清理, 届时"按记录还原"仍可行
    try {
        if (-not (Test-Path $EXT_BACKUP_DIR)) { New-Item -ItemType Directory -Path $EXT_BACKUP_DIR -Force | Out-Null }
        $record | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $EXT_BACKUP_DIR ('record_' + (Get-RecordKey $dll) + '.json')) -Encoding UTF8
    } catch { Write-Log ('警告: 外置记录备份失败(不影响本次安装): ' + $_.Exception.Message) }

    # 构造 P3 跳转(同段文件偏移即相对距离)
    $relJmp = [int]($sites.Cave - ($sites.P3Site + 5))
    $relCall = [int]($sites.CoAddDb - ($sites.Cave + 16))
    $relBack = [int]($sites.RetPoint - ($sites.Cave + 21))
    $siteBytes = [byte[]](@(0xE9) + [BitConverter]::GetBytes($relJmp) + @(0x90, 0x90, 0x90))
    $caveBytes = [byte[]](@(0x49, 0x83, 0x80, 0x48, 0x01, 0x00, 0x00, 0x01, 0x48, 0x89, 0xF2, 0xE8) +
        [BitConverter]::GetBytes($relCall) + @(0xE9) + [BitConverter]::GetBytes($relBack))

    # 写入顺序: 洞穴 -> 跳转 -> P1 -> P2 (先备好洞穴再跳, 避免中途跳进空白)
    Write-Log ('写入洞穴 @0x{0:X} ...' -f $sites.Cave)
    [JuziCore]::Write($dll, $sites.Cave, $caveBytes)
    Write-Log ('写入跳转 @0x{0:X} ...' -f $sites.P3Site)
    [JuziCore]::Write($dll, $sites.P3Site, $siteBytes)
    Write-Log ('跳过删除调用 @0x{0:X} ...' -f $sites.P1Call)
    [JuziCore]::Write($dll, $sites.P1Call, [byte[]](0x90, 0x90, 0x90, 0x90, 0x90))
    Write-Log ('允许新SrvID标志 @0x{0:X} ...' -f $sites.P2Flag)
    [JuziCore]::Write($dll, $sites.P2Flag, [byte[]](0x01))

    # 复读校验
    $v = Get-PatchState $dll
    if ($v.State -eq 'patched') { Write-Log '安装完成 ✔ 重新启动微信后生效' 'green'; return $true }
    Write-Log '安装校验未通过, 请截图反馈!' 'red'
    return $false
}

# ---- 卸载/还原 ----
function Uninstall-Patch([string]$dll) {
    $state = Get-PatchState $dll
    if ($state.State -eq 'clean') { Write-Log '当前为原始状态, 无需还原'; return $true }

    $recPath = "$dll.juzi.record.json"
    $extRec = Join-Path $EXT_BACKUP_DIR ('record_' + (Get-RecordKey $dll) + '.json')
    if ((Test-Path $extRec) -and -not (Test-Path $recPath)) { $recPath = $extRec; Write-Log '同位记录缺失, 改用外置还原记录...' }
    $useRecord = Test-Path $recPath
    $srcDll = ''
    $rec = $null
    if ($useRecord) {
        Write-Log '使用安装记录还原...'
        $rec = Get-Content $recPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } else {
        # 兼容开发工具留下的 .h.bak(原始备份)
        if (Test-Path "$dll.h.bak") { $srcDll = "$dll.h.bak"; Write-Log '使用原始备份(.h.bak)还原...' }
        elseif (Test-Path "$dll.juzi.bak") { $srcDll = "$dll.juzi.bak"; Write-Log '使用完整备份(.juzi.bak)还原...' }
        else { throw '未找到还原记录/备份, 无法自动卸载(可重装微信后重新安装本工具)' }
    }

    # 记录优先: 使用安装时记录的真实位点(已补丁态的洞穴地址无法靠扫描重建)
    $sites = $state.Sites
    if ($useRecord) {
        $sites = @{
            P1Call   = [long]$rec.sites.p1_call
            P2Flag   = [long]$rec.sites.p2_flag
            P3Site   = [long]$rec.sites.p3_site
            Cave     = [long]$rec.sites.cave
            CoAddDb  = [long]$rec.sites.coadd
            RetPoint = ([long]$rec.sites.p3_site + 8)
        }
    }

    function Read-Orig([long]$off, [int]$n) {
        if ($useRecord) {
            $hex = $rec.orig.cave
            if ($off -eq $sites.P1Call) { $hex = $rec.orig.p1 }
            elseif ($off -eq $sites.P2Flag) { $hex = $rec.orig.p2 }
            elseif ($off -eq $sites.P3Site) { $hex = $rec.orig.p3 }
            return , ([byte[]]($hex -split '(..)' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) } | Select-Object -First $n))
        } else {
            return , ([JuziCore]::Read($srcDll, $off, $n))
        }
    }

    # 还原顺序: 先撤跳转->洞穴 -> P1 -> P2
    Write-Log ('还原跳转 @0x{0:X} ...' -f $sites.P3Site)
    [JuziCore]::Write($dll, $sites.P3Site, (Read-Orig $sites.P3Site 8))
    Write-Log ('还原洞穴 @0x{0:X} ...' -f $sites.Cave)
    [JuziCore]::Write($dll, $sites.Cave, (Read-Orig $sites.Cave $CAVE_MIN_RUN))
    Write-Log ('还原删除调用 @0x{0:X} ...' -f $sites.P1Call)
    [JuziCore]::Write($dll, $sites.P1Call, (Read-Orig $sites.P1Call 5))
    Write-Log ('还原标志位 @0x{0:X} ...' -f $sites.P2Flag)
    [JuziCore]::Write($dll, $sites.P2Flag, (Read-Orig $sites.P2Flag 1))

    $v = Get-PatchState $dll
    if ($v.State -eq 'clean') { Write-Log '卸载完成 ✔ 重新启动微信后恢复原版' 'green'; return $true }
    Write-Log '卸载校验未通过, 请截图反馈!' 'red'
    return $false
}

# =============================== CLI 模式 ====================================
function Invoke-Cli {
    # 统一退出通道: 提权链实例(-Pause)先停住等回车, 保证用户能看清结果再关窗;
    # 普通 CLI/自动化调用不带 -Pause, 立即退出不阻塞脚本管道
    function Exit-With([int]$code) {
        if ($Pause) { Write-Host ''; Write-Host '—— 操作结束，按回车键关闭本窗口 ——'; [void][Console]::ReadLine() }
        exit $code
    }
    if (-not $DllPath) { $DllPath = Find-WeixinDll }
    if (-not $DllPath) { Write-Host '[错误] 未找到微信 Weixin.dll, 请用 -DllPath 手动指定'; Exit-With 2 }
    if (-not (Test-Path $DllPath)) { Write-Host ('[错误] 文件不存在: ' + $DllPath); Exit-With 2 }
    Write-Host ("微信文件: " + $DllPath)
    $ver = Get-DllVersion $DllPath
    Write-Host ("版本: " + $ver + $(if ($SUPPORTED_DLL_VERSIONS -contains $ver) { ' (已适配)' } else { ' (注意: 非精确适配版本!)' }))

    if ($Action -eq 'status') {
        try {
            $st = Get-PatchState $DllPath
            Write-Host ("补丁状态: " + $(switch ($st.State) { 'patched' { '已安装' } 'clean' { '未安装' } 'mixed' { '部分/异常' } }))
            Exit-With 0
        } catch { Write-Host ("[错误] " + $_.Exception.Message); Exit-With 1 }
    }

    $acc = Test-WriteAccess $DllPath
    if ($acc -eq 'need-admin') { Write-Host '需要管理员权限, 正在重新以管理员身份启动...'; Invoke-Elevate $Action $DllPath; Exit-With 0 }
    if ($acc -eq 'locked') { Write-Host '[错误] 文件被占用: 请先完全退出微信(托盘右键-退出)后重试'; Exit-With 3 }
    if ($acc) { Write-Host ("[错误] " + $acc); Exit-With 1 }

    try {
        if ($Action -eq 'install') { $ok = Install-Patch $DllPath } else { $ok = Uninstall-Patch $DllPath }
        Exit-With $(if ($ok) { 0 } else { 1 })
    } catch { Write-Host ("[错误] " + $_.Exception.Message); Exit-With 1 }
}

# =============================== GUI 模式 ====================================
function Invoke-Gui {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Juzi·微信防撤回 v1.1  ——  消息保留 + 撤回提示'
    $form.ClientSize = New-Object System.Drawing.Size(640, 540)
    $form.StartPosition = 'Manual'
    $form.Location = New-Object System.Drawing.Point(30, 20)
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)

    $lbl = { param($text, $x, $y, $w) $l = New-Object System.Windows.Forms.Label; $l.Text = $text; $l.Location = New-Object System.Drawing.Point($x, $y); $l.Size = New-Object System.Drawing.Size($w, 20); $form.Controls.Add($l); $l }

    $null = & $lbl '微信位置:' 16 16 70
    $txtPath = New-Object System.Windows.Forms.TextBox
    $txtPath.Location = New-Object System.Drawing.Point(90, 13); $txtPath.Size = New-Object System.Drawing.Size(440, 24)
    $txtPath.ReadOnly = $true
    $form.Controls.Add($txtPath)
    $btnBrowse = New-Object System.Windows.Forms.Button
    $btnBrowse.Text = '浏览...'; $btnBrowse.Location = New-Object System.Drawing.Point(540, 12); $btnBrowse.Size = New-Object System.Drawing.Size(80, 26)
    $form.Controls.Add($btnBrowse)

    $null = & $lbl '微信版本:' 16 50 70
    $lblVer = & $lbl '' 90 50 300
    $null = & $lbl '补丁状态:' 16 76 70
    $lblState = & $lbl '' 90 76 300
    $lblState.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 10, [System.Drawing.FontStyle]::Bold)

    $btnInstall = New-Object System.Windows.Forms.Button
    $btnInstall.Text = '安装 / 更新补丁'; $btnInstall.Location = New-Object System.Drawing.Point(16, 110); $btnInstall.Size = New-Object System.Drawing.Size(190, 40)
    $btnInstall.BackColor = [System.Drawing.Color]::FromArgb(46, 160, 67); $btnInstall.ForeColor = [System.Drawing.Color]::White
    $form.Controls.Add($btnInstall)

    $btnUninstall = New-Object System.Windows.Forms.Button
    $btnUninstall.Text = '卸载 / 还原原版'; $btnUninstall.Location = New-Object System.Drawing.Point(220, 110); $btnUninstall.Size = New-Object System.Drawing.Size(190, 40)
    $form.Controls.Add($btnUninstall)

    $btnRefresh = New-Object System.Windows.Forms.Button
    $btnRefresh.Text = '刷新状态'; $btnRefresh.Location = New-Object System.Drawing.Point(424, 110); $btnRefresh.Size = New-Object System.Drawing.Size(100, 40)
    $form.Controls.Add($btnRefresh)

    $null = & $lbl '操作日志:' 16 165 100
    $script:LogBox = New-Object System.Windows.Forms.TextBox
    $script:LogBox.Location = New-Object System.Drawing.Point(16, 188); $script:LogBox.Size = New-Object System.Drawing.Size(608, 336)
    $script:LogBox.Multiline = $true; $script:LogBox.ReadOnly = $true; $script:LogBox.ScrollBars = 'Vertical'
    $script:LogBox.BackColor = [System.Drawing.Color]::White
    $form.Controls.Add($script:LogBox)

    # ---- 状态刷新 ----
    function Refresh-Status {
        if (-not $script:DllPath) { $script:DllPath = Find-WeixinDll }
        $txtPath.Text = $(if ($script:DllPath) { $script:DllPath } else { '(未找到, 请点击"浏览"手动选择)' })
        if (-not $script:DllPath) { $lblVer.Text = '-'; $lblState.Text = '未找到微信'; $lblState.ForeColor = 'Red'; return }
        $ver = Get-DllVersion $script:DllPath
        $lblVer.Text = $ver + $(if ($SUPPORTED_DLL_VERSIONS -contains $ver) { ' ✔ 已适配' } else { ' ⚠ 非精确适配版本, 谨慎操作' })
        try {
            $st = Get-PatchState $script:DllPath
            switch ($st.State) {
                'patched' { $lblState.Text = '● 已安装(消息保留 + 撤回提示 生效中)'; $lblState.ForeColor = [System.Drawing.Color]::FromArgb(40, 140, 40) }
                'clean' { $lblState.Text = '○ 未安装'; $lblState.ForeColor = [System.Drawing.Color]::Gray }
                'mixed' { $lblState.Text = '◐ 部分/异常(可能被其他工具修改过)'; $lblState.ForeColor = [System.Drawing.Color]::DarkOrange }
            }
        } catch {
            $lblState.Text = '检测失败: ' + $_.Exception.Message; $lblState.ForeColor = 'Red'
        }
    }

    # ---- 按钮事件 ----
    $btnBrowse.Add_Click({
            $ofd = New-Object System.Windows.Forms.OpenFileDialog
            $ofd.Filter = 'Weixin.dll|Weixin.dll|所有文件|*.*'
            if ($ofd.ShowDialog() -eq 'OK') { $script:DllPath = $ofd.FileName; Refresh-Status }
        })
    $btnRefresh.Add_Click({ Refresh-Status })
    $btnInstall.Add_Click({
            try {
                $acc = Test-WriteAccess $script:DllPath
                if ($acc -eq 'locked') { [System.Windows.Forms.MessageBox]::Show('微信正在运行, 请先完全退出微信(右下角托盘图标右键 → 退出), 然后重试。', '提示', 'OK', 'Warning') | Out-Null; return }
                if ($acc -eq 'need-admin') { Write-Log '需要管理员权限: 正在弹出 UAC 提权窗口, 批准后将在新窗口自动完成安装...'; try { Invoke-Elevate 'install' $script:DllPath } catch { Write-Log ('[错误] 提权已取消/失败: ' + $_.Exception.Message) }; Write-Log '完成后请点 [刷新状态] 查看结果。'; return }
                if ($acc) { throw $acc }
                Install-Patch $script:DllPath | Out-Null
            } catch { Write-Log ('[错误] ' + $_.Exception.Message); [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, '错误', 'OK', 'Error') | Out-Null }
            Refresh-Status
        })
    $btnUninstall.Add_Click({
            $r = [System.Windows.Forms.MessageBox]::Show('确定要卸载并还原为原版微信吗?', '确认', 'YesNo', 'Question')
            if ($r -ne 'Yes') { return }
            try {
                $acc = Test-WriteAccess $script:DllPath
                if ($acc -eq 'locked') { [System.Windows.Forms.MessageBox]::Show('微信正在运行, 请先完全退出微信后重试。', '提示', 'OK', 'Warning') | Out-Null; return }
                if ($acc -eq 'need-admin') { Write-Log '需要管理员权限: 正在弹出 UAC 提权窗口, 批准后将在新窗口自动完成卸载...'; try { Invoke-Elevate 'uninstall' $script:DllPath } catch { Write-Log ('[错误] 提权已取消/失败: ' + $_.Exception.Message) }; Write-Log '完成后请点 [刷新状态] 查看结果。'; return }
                if ($acc) { throw $acc }
                Uninstall-Patch $script:DllPath | Out-Null
            } catch { Write-Log ('[错误] ' + $_.Exception.Message); [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, '错误', 'OK', 'Error') | Out-Null }
            Refresh-Status
        })

    Write-Log ('Juzi·微信防撤回 v1.1  适用版本 ' + ($SUPPORTED_DLL_VERSIONS -join ' / '))
    Write-Log '================================================'
    Refresh-Status
    Write-Log '提示: 安装/卸载前请先完全退出微信; 安装后重新登录即生效。'
    $form.ShowDialog() | Out-Null
}

# =============================== 入口 ========================================
try {
    if ($Cli) { Invoke-Cli } else { Invoke-Gui }
} catch {
    # 兜底错误处理: GUI 用弹窗提示(黑窗口已隐藏, 需保证用户能看到错误), CLI 输出到控制台
    $msg = '[错误] ' + $_.Exception.Message
    if ($Cli) { Write-Host $msg; exit 9 }
    try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue; [void][System.Windows.Forms.MessageBox]::Show($msg, 'Juzi·微信防撤回', 'OK', 'Error') } catch { }
    try { Add-Content -Path (Join-Path $PSScriptRoot 'juzi-error.log') -Value ("[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $_.Exception.Message) -Encoding UTF8 } catch { }
    exit 9
}
