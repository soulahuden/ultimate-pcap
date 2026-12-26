# Builds dist\upcap.exe with the x86_64-pc-windows-gnu toolchain of Rust. Visual Studio is not needed.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$toolchain = 'stable-x86_64-pc-windows-gnu'

rustup component add llvm-tools --toolchain $toolchain
if ($LASTEXITCODE) { throw 'rustup failed. Install Rust from https://rustup.rs first.' }

# The dlltool that comes with Rust needs an assembler that is not included. llvm-ar does the same job
# without one when it is named llvm-dlltool.
$build = Join-Path $env:TEMP 'upcap-build'
New-Item -ItemType Directory -Force $build, dist | Out-Null
$bin = Join-Path (rustc "+$toolchain" --print sysroot) 'lib\rustlib\x86_64-pc-windows-gnu\bin'
Copy-Item "$bin\llvm-ar.exe" "$build\llvm-dlltool.exe" -Force

# An old MinGW in PATH would be used instead of Rust's own linker.
$env:PATH = ($env:PATH -split ';' | Where-Object { $_ -notmatch 'mingw' }) -join ';'
$env:CARGO_TARGET_DIR = "$build\target"
# The second flag keeps your user name out of the program.
$env:CARGO_ENCODED_RUSTFLAGS = "-Cdlltool=$build\llvm-dlltool.exe", "--remap-path-prefix=$env:USERPROFILE=~" -join [char]0x1f

cargo "+$toolchain" build --release --locked
if ($LASTEXITCODE) { throw 'The build failed.' }
# Windows does not allow replacing a running program, but it can be renamed.
Remove-Item dist\upcap-old*.exe -Force -ErrorAction SilentlyContinue
try {
    Copy-Item "$build\target\release\upcap.exe" dist\upcap.exe -Force
} catch [System.IO.IOException] {
    $old = "upcap-old-$(Get-Date -Format HHmmss).exe"
    Rename-Item dist\upcap.exe $old
    Copy-Item "$build\target\release\upcap.exe" dist\upcap.exe
    Write-Host "The version that is still running is now dist\$old. Close it and start the new one."
}
Write-Host "Done: $PSScriptRoot\dist\upcap.exe"
