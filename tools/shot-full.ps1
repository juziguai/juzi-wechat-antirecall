# =============================================================================
# shot-full.ps1 — 全屏截图（真实像素 1440x960, 完整展示所有窗口与输入区）
# 用法: .\shot-full.ps1 -Out research\shots\full_now.png
# 说明: 窗口局部截图会受 DPI 虚拟化裁剪影响(丢失输入框/右缘), 全屏最稳
# =============================================================================
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
if (-not [System.IO.Path]::IsPathRooted($Out)) {
    $Out = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $Out))
}
$bmp = New-Object System.Drawing.Bitmap(1440, 960)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen(0, 0, 0, 0, $bmp.Size)
$dir = Split-Path $Out -Parent
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
Write-Host "SAVED $Out (1440x960)"
