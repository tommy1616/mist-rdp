# Build, package (.cat), and sign MistVDD (UMDF 2.27 + IddCx 1.4) + mist_vdd_setup.exe
# Usage:
#   .\build-vdd.ps1                         # Uses local self-signed Code Signing cert
#   .\build-vdd.ps1 -PfxPath cert.pfx ...   # Uses external signing cert (e.g. SignPath / CI)
param(
    [string]$OutDir = "",
    [string]$PfxPath = "",
    [string]$PfxPassword = "",
    [string]$TimestampUrl = ""
)

$ErrorActionPreference = "Stop"

$DriverSrc = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = (Resolve-Path (Join-Path $DriverSrc "..\..")).Path
$WdkRoot   = Join-Path $RepoRoot "target\wdk-nuget"
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "target\mist-vdd-out"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Locate VS 2019/2022 cl.exe & link.exe
$vcRoot = Get-ChildItem "C:\Program Files (x86)\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*", "C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $vcRoot) { throw "MSVC toolset not found" }
$vcDir = $vcRoot.FullName
$clExe   = Join-Path $vcDir "bin\Hostx64\x64\cl.exe"
$linkExe = Join-Path $vcDir "bin\Hostx64\x64\link.exe"
$dumpbin = Join-Path $vcDir "bin\Hostx64\x64\dumpbin.exe"

$wdkBase    = Join-Path $WdkRoot "Microsoft.Windows.WDK.x64\c"
$sdkCppBase = Join-Path $WdkRoot "Microsoft.Windows.SDK.CPP\c"
$sdkX64Base = Join-Path $WdkRoot "Microsoft.Windows.SDK.CPP.x64\c"

$sdkVer = "10.0.26100.0"
$wdfVer = "2.27"
$iddVer = "1.4"

# Prefer installed Windows Kits 10 SDK libs when linking with VS 2019 (avoids LNK1000 on 26100 ARM64EC/CHPE libs)
$localSdkLib = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.*" -Directory -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.FullName "um\x64\kernel32.lib") } |
    Sort-Object Name -Descending | Select-Object -First 1

$inf2catSrc = Join-Path $wdkBase "bin\$sdkVer\x86\Inf2Cat.exe"
if (-not (Test-Path $inf2catSrc)) {
    $inf2catSrc = (Get-ChildItem $wdkBase -Recurse -Filter "Inf2Cat.exe" | Select-Object -First 1).FullName
}
# .NET Framework Inf2Cat.exe fails to load companion DLLs if its directory path exceeds MAX_PATH (260 chars).
$inf2cat = $inf2catSrc
if ($inf2catSrc.Length -gt 140) {
    $shortToolDir = Join-Path $env:TEMP "mist-inf2cat"
    New-Item -ItemType Directory -Force -Path $shortToolDir | Out-Null
    Copy-Item (Join-Path (Split-Path $inf2catSrc) "*") $shortToolDir -Force
    $inf2cat = Join-Path $shortToolDir "Inf2Cat.exe"
}

$signtool = (Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1).FullName
if (-not $signtool) {
    $signtool = (Get-ChildItem $WdkRoot -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -like "*\x64\*" } | Select-Object -First 1).FullName
}

Write-Host "MSVC     : $vcDir"
Write-Host "WDK      : $wdkBase"
Write-Host "Inf2Cat  : $inf2cat"
Write-Host "SignTool : $signtool"

$incDirs = @(
    (Join-Path $vcDir "include"),
    (Join-Path $sdkCppBase "Include\$sdkVer\ucrt"),
    (Join-Path $sdkCppBase "Include\$sdkVer\shared"),
    (Join-Path $sdkCppBase "Include\$sdkVer\um"),
    (Join-Path $sdkCppBase "Include\$sdkVer\winrt"),
    (Join-Path $wdkBase "Include\$sdkVer\shared"),
    (Join-Path $wdkBase "Include\$sdkVer\um"),
    (Join-Path $wdkBase "Include\wdf\umdf\$wdfVer"),
    (Join-Path $wdkBase "Include\$sdkVer\um\iddcx\$iddVer")
)

$sdkUmLib   = if ($localSdkLib) { Join-Path $localSdkLib.FullName "um\x64" } else { Join-Path $sdkX64Base "um\x64" }
$sdkUcrtLib = if ($localSdkLib) { Join-Path $localSdkLib.FullName "ucrt\x64" } else { Join-Path $sdkX64Base "ucrt\x64" }

$libDirs = @(
    (Join-Path $vcDir "lib\x64"),
    $sdkUmLib,
    $sdkUcrtLib,
    (Join-Path $wdkBase "Lib\$sdkVer\um\x64"),
    (Join-Path $wdkBase "Lib\wdf\umdf\x64\$wdfVer"),
    (Join-Path $wdkBase "Lib\$sdkVer\um\x64\iddcx\$iddVer")
)

$env:INCLUDE = ($incDirs -join ";")
$env:LIB     = ($libDirs -join ";")
$env:PATH    = "$(Join-Path $vcDir 'bin\Hostx64\x64');$env:PATH"

$objDir = Join-Path $OutDir "obj"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# 1. Compile MistVdd.dll (UMDF 2.27 + IddCx 1.4)
Write-Host "`n[1/4] Compiling MistVdd.dll ..."
$vddObj = Join-Path $objDir "mist_vdd.obj"
$vddDll = Join-Path $OutDir "MistVdd.dll"
$vddPdb = Join-Path $OutDir "MistVdd.pdb"

Push-Location $DriverSrc
try {
& $clExe /nologo /c /O2 /Zi /W4 /WX- /EHsc /MT /utf-8 /std:c++17 `
    /D_AMD64_ /DAMD64 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN `
    /DUMDF_VERSION_MAJOR=2 /DUMDF_VERSION_MINOR=27 /DUMDF_USING_NTSTATUS `
    /DIDDCX_VERSION_MAJOR=1 /DIDDCX_VERSION_MINOR=4 `
    /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000008 `
    /Fo"$vddObj" /Fd"$objDir\mist_vdd.pdb" `
    "mist_vdd.cpp"
if ($LASTEXITCODE -ne 0) { throw "cl.exe failed for mist_vdd.cpp (exit $LASTEXITCODE)" }
} finally {
Pop-Location
}

& $linkExe /nologo /DLL /MACHINE:X64 /SUBSYSTEM:WINDOWS `
    /OUT:"$vddDll" /PDB:"$vddPdb" /PDBALTPATH:%_PDB% `
    /DEBUG /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA `
    "$vddObj" `
    WdfDriverStubUm.lib iddcxstub.lib `
    d3d11.lib dxgi.lib dxguid.lib avrt.lib `
    ntdll.lib kernel32.lib user32.lib advapi32.lib ole32.lib uuid.lib
if ($LASTEXITCODE -ne 0) { throw "link.exe failed for MistVdd.dll (exit $LASTEXITCODE)" }

Write-Host "Built $vddDll ($((Get-Item $vddDll).Length) bytes)"

# 2. Compile mist_vdd_setup.exe (SetupAPI installer/uninstaller)
Write-Host "`n[2/4] Compiling mist_vdd_setup.exe ..."
$setupObj = Join-Path $objDir "mist_vdd_setup.obj"
$setupExe = Join-Path $OutDir "mist_vdd_setup.exe"

& $clExe /nologo /c /O2 /W4 /WX- /EHsc /MT /utf-8 /std:c++17 `
    /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN `
    /Fo"$setupObj" `
    (Join-Path $DriverSrc "mist_vdd_setup.cpp")
if ($LASTEXITCODE -ne 0) { throw "cl.exe failed for mist_vdd_setup.cpp (exit $LASTEXITCODE)" }

& $linkExe /nologo /MACHINE:X64 /SUBSYSTEM:CONSOLE `
    /OUT:"$setupExe" /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT `
    "$setupObj" `
    setupapi.lib newdev.lib cfgmgr32.lib advapi32.lib kernel32.lib user32.lib
if ($LASTEXITCODE -ne 0) { throw "link.exe failed for mist_vdd_setup.exe (exit $LASTEXITCODE)" }

Write-Host "Built $setupExe ($((Get-Item $setupExe).Length) bytes)"

# 3. Stage driver package directory and generate MistVdd.cat with Inf2Cat
Write-Host "`n[3/4] Generating MistVdd.cat with Inf2Cat ..."
$pkgDir = Join-Path $OutDir "pkg"
if (Test-Path $pkgDir) { Remove-Item -Recurse -Force $pkgDir }
New-Item -ItemType Directory -Force -Path $pkgDir | Out-Null

Copy-Item $vddDll (Join-Path $pkgDir "MistVdd.dll")
Copy-Item (Join-Path $DriverSrc "MistVdd.inf") (Join-Path $pkgDir "MistVdd.inf")

$catWorkDir = $pkgDir
if ($pkgDir.Length -gt 140) {
    $catWorkDir = Join-Path $env:TEMP "mist-vdd-cat"
    if (Test-Path $catWorkDir) { Remove-Item -Recurse -Force $catWorkDir }
    New-Item -ItemType Directory -Force -Path $catWorkDir | Out-Null
    Copy-Item (Join-Path $pkgDir "*") $catWorkDir -Force
}

& $inf2cat /driver:"$catWorkDir" /os:10_x64 /verbose
if ($LASTEXITCODE -ne 0) { throw "Inf2Cat.exe failed (exit $LASTEXITCODE)" }

$catSrc = Join-Path $catWorkDir "MistVdd.cat"
if (-not (Test-Path $catSrc)) { throw "MistVdd.cat was not produced!" }
$catFile = Join-Path $pkgDir "MistVdd.cat"
if ($catWorkDir -ne $pkgDir) {
    Copy-Item $catSrc $catFile -Force
}

# 4. Sign MistVdd.dll, MistVdd.cat, and mist_vdd_setup.exe
Write-Host "`n[4/4] Signing MistVdd.dll, MistVdd.cat, mist_vdd_setup.exe ..."
$cerOut = Join-Path $pkgDir "MistVdd.cer"

if ($PfxPath) {
    $signArgs = @("sign", "/fd", "SHA256", "/f", $PfxPath)
    if ($PfxPassword) { $signArgs += @("/p", $PfxPassword) }
    if ($TimestampUrl) { $signArgs += @("/tr", $TimestampUrl, "/td", "SHA256") }
    foreach ($f in @((Join-Path $pkgDir "MistVdd.dll"), $catFile, $setupExe)) {
        & $signtool @($signArgs + @($f))
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $f" }
    }
} else {
    $subject = "CN=MistStream Local Virtual Display"
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
        $_.Subject -eq $subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddMonths(6)
    } | Sort-Object NotAfter -Descending | Select-Object -First 1

    if (-not $cert) {
        Write-Host "Creating self-signed Code Signing cert ($subject) in CurrentUser\My ..."
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $subject `
            -FriendlyName "MistStream Local Virtual Display" `
            -KeyAlgorithm RSA `
            -KeyLength 2048 `
            -HashAlgorithm SHA256 `
            -CertStoreLocation "Cert:\CurrentUser\My" `
            -NotAfter (Get-Date).AddYears(5)
    }

    Export-Certificate -Cert $cert -FilePath $cerOut -Type CERT | Out-Null
    Write-Host "Exported public cert to $cerOut (Thumbprint: $($cert.Thumbprint))"

    foreach ($f in @((Join-Path $pkgDir "MistVdd.dll"), $catFile, $setupExe)) {
        & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $f
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $f" }
    }
}

Copy-Item $setupExe (Join-Path $pkgDir "mist_vdd_setup.exe")
Copy-Item (Join-Path $DriverSrc "install-mist-vdd.bat") (Join-Path $pkgDir "install-mist-vdd.bat")
Copy-Item (Join-Path $DriverSrc "uninstall-mist-vdd.bat") (Join-Path $pkgDir "uninstall-mist-vdd.bat")

Write-Host "`n=== Exports of MistVdd.dll ==="
& $dumpbin /exports (Join-Path $pkgDir "MistVdd.dll") | Select-String -Pattern "DriverEntry|FxDriverEntry|ordinal|name"

Write-Host "`n=== Driver Package Ready: $pkgDir ==="
Get-ChildItem $pkgDir | Format-Table Name, Length, LastWriteTime -AutoSize
