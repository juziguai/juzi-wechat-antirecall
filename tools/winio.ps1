# =============================================================================
# winio.ps1 — 窗口 IO 单步动作工具（激活/点击/右键/按键/Unicode 打字）
# -----------------------------------------------------------------------------
# 用法（单次一个动作, 便于逐步校准）:
#   .\winio.ps1 -Action activate -Hwnd 0xD520288
#   .\winio.ps1 -Action click  -X 300 -Y 200
#   .\winio.ps1 -Action rclick -X 300 -Y 200
#   .\winio.ps1 -Action key    -Key '{ESC}'        # 支持 {ESC} {ENTER} {TAB} {DOWN} 等
#   .\winio.ps1 -Action type   -Text 'RT-1 测试'   # 逐字符 Unicode 注入(支持中文)
#   .\winio.ps1 -Action ctrlv                     # Ctrl+V(配合系统剪贴板)
# 说明:
#   - 坐标 = 物理像素屏幕坐标(本机 PowerShell 为 DPI 感知, 与截图 1:1)
#   - click 前后各等 120ms, 避免微信把"激活+点击"吞掉
# =============================================================================
param(
    [Parameter(Mandatory = $true)][ValidateSet('activate', 'click', 'rclick', 'key', 'type', 'ctrlv', 'dblclick', 'hover', 'pclick', 'prclick', 'ctrla')][string]$Action,
    [int]$X = -1,
    [int]$Y = -1,
    [Int64]$Hwnd = 0,
    [string]$Key = '',
    [string]$Text = ''
)
$ErrorActionPreference = 'Stop'
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W32IO {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
    // PostMessage 点击: 客户端坐标 = 截图坐标(本窗口客户区偏移 0,0), 完全绕开屏幕 DPI 坐标体系
    public static void ClickMsg(IntPtr h, int x, int y, bool right) {
        IntPtr lp = (IntPtr)((y << 16) | (x & 0xFFFF));
        PostMessage(h, 0x0200, IntPtr.Zero, lp);              // WM_MOUSEMOVE
        System.Threading.Thread.Sleep(30);
        PostMessage(h, right ? 0x0204u : 0x0201u, right ? (IntPtr)2 : (IntPtr)1, lp); // DOWN
        System.Threading.Thread.Sleep(50);
        PostMessage(h, right ? 0x0205u : 0x0202u, IntPtr.Zero, lp); // UP
    }
    public static void CtrlA() {
        Vk(0x11, false); System.Threading.Thread.Sleep(30);
        Vk(0x41, false); System.Threading.Thread.Sleep(30);
        Vk(0x41, true); System.Threading.Thread.Sleep(30);
        Vk(0x11, true);
    }
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT { public uint type; public MOUSEINPUT mi; public KEYBDINPUT ki; }
    [DllImport("user32.dll", SetLastError=true)] public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    public const uint INPUT_KEYBOARD = 1;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint KEYEVENTF_UNICODE = 0x0004;
    public static void Click(int x, int y, bool right) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(60);
        if (right) {
            mouse_event(0x0008, 0, 0, 0, UIntPtr.Zero);   // RIGHTDOWN
            System.Threading.Thread.Sleep(30);
            mouse_event(0x0010, 0, 0, 0, UIntPtr.Zero);   // RIGHTUP
        } else {
            mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);   // LEFTDOWN
            System.Threading.Thread.Sleep(30);
            mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);   // LEFTUP
        }
    }
    public static void DoubleClick(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(60);
        for (int i = 0; i < 2; i++) {
            mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
            System.Threading.Thread.Sleep(25);
            mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
            System.Threading.Thread.Sleep(60);
        }
    }
    // 逐字符 Unicode 注入(支持中文), 这是最稳的文本输入方式
    public static void TypeUnicode(string s) {
        foreach (char c in s) {
            var down = new INPUT(); down.type = INPUT_KEYBOARD; down.ki.wScan = c; down.ki.dwFlags = KEYEVENTF_UNICODE;
            var up = new INPUT(); up.type = INPUT_KEYBOARD; up.ki.wScan = c; up.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            SendInput(1, new INPUT[] { down }, Marshal.SizeOf(typeof(INPUT)));
            System.Threading.Thread.Sleep(12);
            SendInput(1, new INPUT[] { up }, Marshal.SizeOf(typeof(INPUT)));
            System.Threading.Thread.Sleep(12);
        }
    }
    public static void Vk(byte vk, bool up) {
        keybd_event(vk, 0, up ? 0x0002u : 0u, UIntPtr.Zero);
    }
    public static void CtrlV() {
        Vk(0x11, false); Vk(0x56, false); System.Threading.Thread.Sleep(40); Vk(0x56, true); Vk(0x11, true);
    }
}
"@

switch ($Action) {
    'activate' {
        if ($Hwnd -eq 0) { throw 'activate 需要 -Hwnd' }
        [void][W32IO]::ShowWindow([IntPtr]$Hwnd, 9)
        [void][W32IO]::SetForegroundWindow([IntPtr]$Hwnd)
        Start-Sleep -Milliseconds 200
        # 前台锁(foreground lock)常见导致静默失败: 用 ALT 轻敲解锁后再试
        if ([W32IO]::GetForegroundWindow() -ne [IntPtr]$Hwnd) {
            [W32IO]::Vk(0x12, $false); Start-Sleep -Milliseconds 30; [W32IO]::Vk(0x12, $true)
            Start-Sleep -Milliseconds 120
            [void][W32IO]::SetForegroundWindow([IntPtr]$Hwnd)
            Start-Sleep -Milliseconds 150
        }
        $fg = [W32IO]::GetForegroundWindow()
        Write-Host ("activate hwnd=0x{0:X} fgNow=0x{1:X} ok={2}" -f $Hwnd, $fg.ToInt64(), ($fg -eq [IntPtr]$Hwnd))
    }
    'click' {
        if ($X -lt 0) { throw 'click 需要 -X -Y' }
        [W32IO]::Click($X, $Y, $false)
        Write-Host "clicked ($X,$Y)"
    }
    'rclick' {
        if ($X -lt 0) { throw 'rclick 需要 -X -Y' }
        [W32IO]::Click($X, $Y, $true)
        Write-Host "right-clicked ($X,$Y)"
    }
    'dblclick' {
        if ($X -lt 0) { throw 'dblclick 需要 -X -Y' }
        [W32IO]::DoubleClick($X, $Y)
        Write-Host "double-clicked ($X,$Y)"
    }
    'key' {
        # 支持 {ESC} {ENTER} {TAB} {UP} {DOWN} {LEFT} {RIGHT} {DEL} {BACKSPACE} {F2} 与单字符
        $map = @{ '{ESC}'=0x1B; '{ENTER}'=0x0D; '{TAB}'=0x09; '{UP}'=0x26; '{DOWN}'=0x28; '{LEFT}'=0x25; '{RIGHT}'=0x27; '{DEL}'=0x2E; '{BACKSPACE}'=0x08; '{F2}'=0x71; '{HOME}'=0x24; '{END}'=0x23; '{SPACE}'=0x20 }
        $k = $Key.ToUpper()
        if ($map.ContainsKey($k)) {
            [W32IO]::Vk([byte]$map[$k], $false); Start-Sleep -Milliseconds 40; [W32IO]::Vk([byte]$map[$k], $true)
        } elseif ($Key.Length -eq 1) {
            $vk = [byte][char]$Key.ToUpper()[0]
            [W32IO]::Vk($vk, $false); Start-Sleep -Milliseconds 40; [W32IO]::Vk($vk, $true)
        } else { throw "不支持的按键: $Key" }
        Write-Host "key $Key sent"
    }
    'type' {
        if (-not $Text) { throw 'type 需要 -Text' }
        [W32IO]::TypeUnicode($Text)
        Write-Host "typed $($Text.Length) chars"
    }
    'ctrlv' {
        [W32IO]::CtrlV()
        Write-Host 'ctrl+v sent'
    }
    'hover' {
        if ($X -lt 0) { throw 'hover 需要 -X -Y' }
        [void][W32IO]::SetCursorPos($X, $Y)
        Start-Sleep -Milliseconds 120
        $p = New-Object W32IO+POINT
        [void][W32IO]::GetCursorPos([ref]$p)
        Write-Host "cursor moved ($X,$Y) readback=($($p.X),$($p.Y))"
    }
    'pclick' {
        if ($X -lt 0 -or $Hwnd -eq 0) { throw 'pclick 需要 -Hwnd -X -Y(客户区坐标)' }
        [W32IO]::ClickMsg([IntPtr]$Hwnd, $X, $Y, $false)
        Write-Host "pclick client($X,$Y) hwnd=0x$($Hwnd.ToString('X'))"
    }
    'prclick' {
        if ($X -lt 0 -or $Hwnd -eq 0) { throw 'prclick 需要 -Hwnd -X -Y(客户区坐标)' }
        [W32IO]::ClickMsg([IntPtr]$Hwnd, $X, $Y, $true)
        Write-Host "prclick client($X,$Y) hwnd=0x$($Hwnd.ToString('X'))"
    }
    'ctrla' {
        [W32IO]::CtrlA()
        Write-Host 'ctrl+a sent'
    }
}
