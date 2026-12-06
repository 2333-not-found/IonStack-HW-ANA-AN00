<#
  build_ionstack.ps1 - build the IonStack-HW ANA-AN00 payloads on Windows
  without GNU make.

  Mirrors the Makefile targets exactly:
    embed  : cve_exp64_arm64 (-static, NOT -static-pie: the Kirin 990 /
             HarmonyOS-4 loader SIGSEGVs before main() on static-pie)
    embed  : hu_arm64       (-fPIE -pie)
    preload: cve-2026-43499 (-fPIC -shared, LD_PRELOAD payload)

  Usage:
    powershell -ExecutionPolicy Bypass -File tools\build_ionstack.ps1
    powershell ... -Project WLZ-AN00 -Api 31 -NdkRoot D:\android-ndk-r29

  Output:
    build\<Project>\bin\cve-2026-43499     (the .so; push it as cve.so)
    build\<Project>\bin\cve-v<N>.so        (versioned copy; ALWAYS push a new
                                            name, see README)
    build\embed\cve_exp64_arm64, hu_arm64

  NDK resolution order: -NdkRoot, $env:ANDROID_NDK_HOME,
  $env:ANDROID_NDK_ROOT, then ../android-ndk-* / ../../android-ndk-* next to
  this repo.
#>
param(
  [string]$Project = 'ANA-AN00',
  [int]$Api = 31,
  [string]$NdkRoot,
  [switch]$NoVersion
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot          # repo root
$tgt = Join-Path $root "src\targets\$Project"
$embed = Join-Path $root 'build\embed'
$out = Join-Path $root "build\$Project\bin"

if (-not (Test-Path (Join-Path $tgt 'target.h'))) {
  throw "unknown target '$Project': missing src\targets\$Project\target.h"
}

# ---- locate the NDK -------------------------------------------------------
function Find-Ndk {
  param([string]$Hint)
  $cands = @()
  if ($Hint) { $cands += $Hint }
  if ($env:ANDROID_NDK_HOME) { $cands += $env:ANDROID_NDK_HOME }
  if ($env:ANDROID_NDK_ROOT) { $cands += $env:ANDROID_NDK_ROOT }
  foreach ($base in @($root, (Split-Path -Parent $root))) {
    $cands += (Get-ChildItem -Directory -Path $base -Filter 'android-ndk-*' -ErrorAction SilentlyContinue |
               ForEach-Object { $_.FullName })
  }
  foreach ($c in $cands) {
    $cc = Join-Path $c "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android$Api-clang.cmd"
    if (Test-Path $cc) { return $c }
  }
  throw "NDK not found. Pass -NdkRoot <path> or set ANDROID_NDK_HOME. Looked for toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android$Api-clang.cmd"
}

if (-not $NdkRoot) { $NdkRoot = Find-Ndk $null }
$ndkBin = Join-Path $NdkRoot 'toolchains\llvm\prebuilt\windows-x86_64\bin'
$cc = Join-Path $ndkBin "aarch64-linux-android$Api-clang.cmd"
if (-not (Test-Path $cc)) { throw "compiler wrapper missing: $cc" }

New-Item -ItemType Directory -Force $embed | Out-Null
New-Item -ItemType Directory -Force $out | Out-Null

# The compiler wrapper is a .cmd shim, so the quotes around the include path
# must survive cmd.exe: pass them backslash-escaped (single-quoted string, so
# the backslashes are literal).
$tgtDef = '-DTARGET_CONFIG_H=\"targets/' + $Project + '/target.h\"'

function Run([string]$what, [string[]]$argv) {
  Write-Host "== $what" -ForegroundColor Cyan
  & $cc @argv
  if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" }
}

Push-Location $root
try {
  # 1) embedded 64-bit stage.  -fno-pie -static is REQUIRED on Kirin 990.
  Run 'embed exp64' @(
    '-O2', '-g0', '-Wall', '-Isrc', "-I$tgt",
    '-fno-pie', '-static', '-pthread',
    (Join-Path $tgt 'exp64\main.c'), (Join-Path $tgt 'exp64\stack.c'),
    '-o', (Join-Path $embed 'cve_exp64_arm64')
  )

  # 2) hu client
  Run 'embed hu' @(
    '-fPIE', '-pie', '-O2', '-g0', '-Wall', '-Wextra',
    '-Isrc', "-I$tgt",
    $tgtDef,
    '-Wno-unused-parameter', '-Wno-sign-compare', '-Wno-unused-function',
    '-Wformat=2', '-Wno-format-nonliteral', '-Werror=return-type',
    (Join-Path $tgt 'hu.c'),
    '-o', (Join-Path $embed 'hu_arm64')
  )

  # 3) the LD_PRELOAD payload (same source list as CORE_SRCS + preload.c)
  Run 'preload .so' @(
    '-fPIC', '-shared', '-O2', '-g0', '-Wall', '-Wextra',
    '-Isrc', "-I$tgt",
    $tgtDef,
    '-Wno-unused-parameter', '-Wno-sign-compare', '-Wno-unused-function',
    '-Wformat=2', '-Wno-format-nonliteral', '-Werror=return-type',
    (Join-Path $tgt 'main.c'), (Join-Path $tgt 'util.c'), (Join-Path $tgt 'slide.c'),
    (Join-Path $tgt 'fops.c'), (Join-Path $tgt 'relay.c'), (Join-Path $tgt 'hvc_rw.c'),
    (Join-Path $tgt 'selinux_spoof.c'), 'src\vmemmap.c', (Join-Path $tgt 'api.c'),
    (Join-Path $tgt 'exp64_blob.S'), (Join-Path $tgt 'hu_blob.S'), (Join-Path $tgt 'root.c'),
    (Join-Path $tgt 'preload.c'),
    '-o', (Join-Path $out 'cve-2026-43499'),
    '-pthread', '-ldl'
  )

  # 4) versioned copy.  Every push to the device must use a NEW file name:
  #    a failed/raced push otherwise leaves the previous binary in place and
  #    the run tells you nothing.
  if (-not $NoVersion) {
    $verFile = Join-Path $root 'ver.txt'
    $n = 1
    if (Test-Path $verFile) { $n = [int](Get-Content $verFile) + 1 }
    Set-Content $verFile $n
    $vg = Join-Path $out ("cve-v$n.so")
    Copy-Item (Join-Path $out 'cve-2026-43499') $vg -Force
    $h = (Get-FileHash $vg -Algorithm MD5).Hash.ToLower()
    $len = (Get-Item $vg).Length
    Write-Host "VERSION cve-v$n.so md5=$h size=$len" -ForegroundColor Green
  }

  Get-ChildItem $out, $embed | Select-Object Name, Length | Format-Table -AutoSize
} finally { Pop-Location }
