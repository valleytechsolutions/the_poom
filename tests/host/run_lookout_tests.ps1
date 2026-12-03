# SPDX-License-Identifier: MIT
param(
    [string]$Compiler = 'gcc',
    [string]$CxxCompiler = 'g++',
    [switch]$NoScreens
)
# LOOKOUT host checks: classifier, radio engine and THREAT DETECT screens.
# Writes everything under the ignored build\host-lookout folder; the screen
# dumps land in build\host-lookout\screens (PNG files too when Python with
# Pillow is installed). No serial port, radio or SD card is used.
$ErrorActionPreference = 'Stop'
$sourceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$outputDir = Join-Path $sourceRoot 'build\host-lookout'
$screens = Join-Path $outputDir 'screens'
New-Item -ItemType Directory -Force -Path $outputDir, $screens | Out-Null
$Compiler = (Get-Command $Compiler -ErrorAction Stop).Source
$CxxCompiler = (Get-Command $CxxCompiler -ErrorAction Stop).Source
$exe = if ($env:OS -eq 'Windows_NT') { '.exe' } else { '' }

$lookoutInc = Join-Path $sourceRoot 'applications\poom_lookout\include'
$lookoutSrc = Join-Path $sourceRoot 'applications\poom_lookout\src'
$sig = Join-Path $lookoutSrc 'poom_lookout_sig.c'
$display = Join-Path $sourceRoot 'modules\poom_arduboy_display'
$uiStubs = Join-Path $PSScriptRoot 'lookout_ui'
$engineStubs = Join-Path $PSScriptRoot 'lookout_engine'

$savedPath = $env:PATH
Push-Location $outputDir
try {
    $env:PATH = (Split-Path -Parent $Compiler) + [IO.Path]::PathSeparator + $env:PATH

    # 1. Signature classifier (MIT-era Dragon Detector / Quartermaster rules).
    $program = Join-Path $outputDir ('test_lookout_sig' + $exe)
    & $Compiler '-std=c11' '-Wall' '-Wextra' '-Werror' '-I' $lookoutInc '-I' $lookoutSrc `
        $sig (Join-Path $PSScriptRoot 'test_lookout_sig.c') '-o' $program
    if ($LASTEXITCODE -ne 0) { throw 'LOOKOUT classifier compilation failed' }
    & $program
    if ($LASTEXITCODE -ne 0) { throw 'LOOKOUT classifier tests failed' }

    # 2. Radio engine on a fake clock (fake SD card: .\lookout_sd).
    $program = Join-Path $outputDir ('test_lookout_engine' + $exe)
    & $Compiler '-std=c11' '-Wall' '-Wextra' '-Werror' '-D_DEFAULT_SOURCE' `
        '-I' $engineStubs '-I' $uiStubs '-I' $lookoutInc '-I' $lookoutSrc `
        (Join-Path $PSScriptRoot 'test_lookout_engine.c') $sig '-o' $program
    if ($LASTEXITCODE -ne 0) { throw 'LOOKOUT engine compilation failed' }
    & $program
    if ($LASTEXITCODE -ne 0) { throw 'LOOKOUT engine tests failed' }

    # 3. THREAT DETECT screens with the real display code.
    $displayObj = Join-Path $outputDir 'poom_arduboy_display.o'
    & $CxxCompiler '-std=c++17' '-c' '-I' $uiStubs '-I' (Join-Path $display 'include') `
        '-I' (Join-Path $sourceRoot 'board\include') `
        (Join-Path $display 'poom_arduboy_display.cpp') '-o' $displayObj
    if ($LASTEXITCODE -ne 0) { throw 'display compilation failed' }
    $program = Join-Path $outputDir ('test_lookout_ui' + $exe)
    & $Compiler '-std=c11' '-Wall' '-Wextra' '-Werror' '-D_DEFAULT_SOURCE' `
        '-I' $uiStubs `
        '-I' (Join-Path $sourceRoot 'board\include') `
        '-I' (Join-Path $sourceRoot 'drivers\button_driver\include') `
        '-I' (Join-Path $sourceRoot 'drivers\buzzer\include') `
        '-I' (Join-Path $sourceRoot 'applications\poom_led_rainbow\include') `
        '-I' $lookoutInc '-I' $lookoutSrc `
        '-I' (Join-Path $sourceRoot 'applications\poom_app_pack\include') `
        '-I' (Join-Path $display 'include') `
        (Join-Path $PSScriptRoot 'test_lookout_ui.c') $sig `
        (Join-Path $display 'poom_arduboy_font5x7.c') $displayObj '-lstdc++' '-o' $program
    if ($LASTEXITCODE -ne 0) { throw 'LOOKOUT UI compilation failed' }
    & $program $screens
    if ($LASTEXITCODE -ne 0) { throw 'LOOKOUT UI tests failed' }

    if (-not $NoScreens) {
        $python = Get-Command python -ErrorAction SilentlyContinue
        if ($null -eq $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
        if ($null -ne $python) {
            & $python.Source (Join-Path $uiStubs 'render_screens.py') $screens 4
            if ($LASTEXITCODE -ne 0) { Write-Warning 'Screen PNGs not written (needs Python with Pillow).' }
        } else {
            Write-Warning "Python not found: raw screen dumps are in $screens"
        }
    }
} finally {
    Pop-Location
    $env:PATH = $savedPath
}
