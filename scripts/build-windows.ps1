<#
.SYNOPSIS
    Builds Keeper (Next) UI, Rust workspace binaries (including keeper-platform),
    Tauri desktop host, and optional WiX v4 MSI / portable Zip / NSIS packages.

.PARAMETER Configuration
    Build configuration: Release (default) or Debug.

.PARAMETER SkipUi
    Skip npm ci && npm run build in crates/keeper-ui/ui (requires existing dist/ output).

.PARAMETER SkipBuild
    Skip UI build, Cargo builds, and staging binary copies (implies -SkipUi) so pre-signed
    executables in target\staging\<Configuration>\bin are preserved for packaging.

.PARAMETER PackageWix
    Build target\packages\Keeper-<version>-windows-x64.msi via WiX v4 (wix build).

.PARAMETER PackageZip
    Build target\packages\Keeper-<version>-windows-x64.zip containing all 9 binaries and skills\SKILL.md.

.PARAMETER PackageNsis
    Build target\packages\KeeperSetup-<version>-windows-x64.exe via NSIS (makensis).
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    [switch]$SkipUi,

    [switch]$SkipBuild,

    [switch]$PackageWix,

    [switch]$PackageZip,

    [switch]$PackageNsis
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][string[]]$Arguments = @(),
        [Parameter()][string]$WorkingDirectory = $PWD.Path
    )

    $display = "$FilePath $($Arguments -join ' ')"
    Write-Host ">> [$WorkingDirectory] $display" -ForegroundColor Cyan
    Push-Location $WorkingDirectory
    try {
        & $FilePath @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Command failed with exit code ${LASTEXITCODE}: $display"
        }
    }
    finally {
        Pop-Location
    }
}

function Get-WorkspaceSemVer {
    param(
        [Parameter(Mandatory = $true)][string]$CargoTomlPath
    )

    if (-not (Test-Path $CargoTomlPath)) {
        throw "Workspace Cargo.toml not found: $CargoTomlPath"
    }

    $inWorkspacePackage = $false
    foreach ($line in Get-Content -Path $CargoTomlPath) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[(.+)\]$') {
            $inWorkspacePackage = ($Matches[1].Trim() -eq 'workspace.package')
            continue
        }
        if ($inWorkspacePackage -and $trimmed -match '^version\s*=\s*"(\d+\.\d+\.\d+)(?:-[^"]+)?"') {
            return $Matches[1]
        }
    }
    throw "Unable to locate [workspace.package] version = `"X.Y.Z`" in $CargoTomlPath"
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$CargoTomlPath = Join-Path $RepoRoot 'Cargo.toml'
$SemVer = Get-WorkspaceSemVer -CargoTomlPath $CargoTomlPath
$MsiVersion = "$SemVer.0"
$ConfigLower = $Configuration.ToLowerInvariant()
$VersionSuffix = if ($Configuration -eq 'Release') { $SemVer } else { "$SemVer-$Configuration" }
$UiDir = Join-Path $RepoRoot 'crates\keeper-ui\ui'
$UiDistDir = Join-Path $UiDir 'dist'
$TauriDir = Join-Path $RepoRoot 'crates\keeper-ui\src-tauri'
$SkillSourcePath = Join-Path $RepoRoot 'skills\keeper\SKILL.md'
$WorkspaceTargetBinDir = Join-Path $RepoRoot "target\$ConfigLower"
$TauriTargetBinDir = Join-Path $TauriDir "target\$ConfigLower"
$StageDir = Join-Path $RepoRoot "target\staging\$Configuration"
$StageBinDir = Join-Path $StageDir 'bin'
$StageSkillsDir = Join-Path $StageDir 'skills'
$StageSkillPath = Join-Path $StageSkillsDir 'SKILL.md'
$PackageDir = Join-Path $RepoRoot 'target\packages'

$WorkspaceExecutables = @(
    'keeper-vault-worker.exe',
    'keeper-html-worker.exe',
    'keeper-prompt.exe',
    'keeper-service.exe',
    'keeper-agent.exe',
    'keepassxc-agent.exe',
    'keeper-runner.exe',
    'keeper-connect.exe'
)

$AllExpectedExecutables = @('keeper.exe') + $WorkspaceExecutables

if ($SkipBuild) {
    $SkipUi = $true
}

Write-Host "=== Keeper Windows Build ($Configuration, v$SemVer / MSI $MsiVersion) ===" -ForegroundColor Green
Write-Host "RepoRoot: $RepoRoot"

# 1. Build React/Vite frontend bundle
if (-not $SkipUi) {
    $NpmCmd = (Get-Command npm.cmd -ErrorAction SilentlyContinue)
    if (-not $NpmCmd) {
        $NpmCmd = Get-Command npm -ErrorAction Stop
    }
    Invoke-Checked -FilePath $NpmCmd.Source -Arguments @('ci') -WorkingDirectory $UiDir
    Invoke-Checked -FilePath $NpmCmd.Source -Arguments @('run', 'build') -WorkingDirectory $UiDir
}
else {
    Write-Host "Skipping UI build (-SkipUi / -SkipBuild specified)." -ForegroundColor Yellow
}

if (-not $SkipBuild -and -not (Test-Path (Join-Path $UiDistDir 'index.html'))) {
    throw "UI build artifact missing at '$UiDistDir\index.html'. Re-run without -SkipUi."
}

# 2. Build all workspace Rust binaries (and verify keeper-platform service/prompt binaries)
if (-not $SkipBuild) {
    $CargoCmd = (Get-Command cargo -ErrorAction Stop).Source
    $CargoWorkspaceArgs = @('build', '--workspace', '--locked', '--bins')
    if ($Configuration -eq 'Release') {
        $CargoWorkspaceArgs += '--release'
    }
    Invoke-Checked -FilePath $CargoCmd -Arguments $CargoWorkspaceArgs -WorkingDirectory $RepoRoot

    $CargoServiceArgs = @('build', '--locked', '-p', 'keeper-platform', '--bin', 'keeper-service', '--bin', 'keeper-prompt')
    if ($Configuration -eq 'Release') {
        $CargoServiceArgs += '--release'
    }
    Invoke-Checked -FilePath $CargoCmd -Arguments $CargoServiceArgs -WorkingDirectory $RepoRoot

    # 3. Build Tauri v2 desktop host (crates/keeper-ui/src-tauri)
    $HasCargoTauri = $false
    Push-Location $TauriDir
    try {
        & $CargoCmd tauri --version *> $null
        if ($LASTEXITCODE -eq 0) {
            $HasCargoTauri = $true
        }
    }
    catch {
        $HasCargoTauri = $false
    }
    finally {
        Pop-Location
    }

    if ($HasCargoTauri) {
        $TauriConfigOverride = if ($PSVersionTable.PSVersion.Major -ge 7) {
            '{"build":{"beforeBuildCommand":""}}'
        }
        else {
            '{\"build\":{\"beforeBuildCommand\":\"\"}}'
        }
        $TauriArgs = @('tauri', 'build', '--no-bundle', '--config', $TauriConfigOverride)
        if ($Configuration -eq 'Debug') {
            $TauriArgs += '--debug'
        }
        $TauriArgs += @('--', '--locked')
        Invoke-Checked -FilePath $CargoCmd -Arguments $TauriArgs -WorkingDirectory $TauriDir
    }
    else {
        Write-Warning "cargo-tauri CLI not detected; building keeper-desktop host directly via cargo build --locked."
        $TauriCargoArgs = @('build', '--locked', '--features', 'custom-protocol')
        if ($Configuration -eq 'Release') {
            $TauriCargoArgs += '--release'
        }
        Invoke-Checked -FilePath $CargoCmd -Arguments $TauriCargoArgs -WorkingDirectory $TauriDir
    }

    # 4. Stage and verify all 9 expected Windows executables + skills/SKILL.md
    New-Item -ItemType Directory -Path $StageBinDir -Force | Out-Null
    New-Item -ItemType Directory -Path $StageSkillsDir -Force | Out-Null

    $DesktopCandidateNames = @('keeper.exe', 'Keeper.exe', 'keeper-desktop.exe')
    $DesktopSourcePath = $null
    foreach ($candidate in $DesktopCandidateNames) {
        $path = Join-Path $TauriTargetBinDir $candidate
        if (Test-Path $path) {
            $DesktopSourcePath = $path
            break
        }
    }
    if (-not $DesktopSourcePath) {
        throw "Expected Tauri desktop binary not found under '$TauriTargetBinDir' (checked: $($DesktopCandidateNames -join ', '))."
    }

    Copy-Item -Path $DesktopSourcePath -Destination (Join-Path $StageBinDir 'keeper.exe') -Force

    foreach ($exe in $WorkspaceExecutables) {
        $src = Join-Path $WorkspaceTargetBinDir $exe
        if (-not (Test-Path $src)) {
            throw "Expected workspace executable missing: $src"
        }
        Copy-Item -Path $src -Destination (Join-Path $StageBinDir $exe) -Force
    }

    if (-not (Test-Path $SkillSourcePath)) {
        throw "Expected Keeper agent skill missing: $SkillSourcePath"
    }
    Copy-Item -Path $SkillSourcePath -Destination $StageSkillPath -Force
}
else {
    Write-Host "Skipping Cargo/Tauri builds and staging copies (-SkipBuild specified); reusing staged binaries in '$StageBinDir'." -ForegroundColor Yellow
    if (-not (Test-Path $StageSkillPath) -and (Test-Path $SkillSourcePath)) {
        New-Item -ItemType Directory -Path $StageSkillsDir -Force | Out-Null
        Copy-Item -Path $SkillSourcePath -Destination $StageSkillPath -Force
    }
}

Write-Host "`nVerified staged binaries in '$StageBinDir':" -ForegroundColor Green
foreach ($exe in $AllExpectedExecutables) {
    $staged = Join-Path $StageBinDir $exe
    if (-not (Test-Path $staged)) {
        throw "Staging verification failed: missing $staged"
    }
    $item = Get-Item $staged
    if ($item.Length -le 0) {
        throw "Staging verification failed: empty executable $staged"
    }
    $hash = (Get-FileHash -Path $staged -Algorithm SHA256).Hash
    Write-Host ("  {0,-26} {1,10:N0} bytes  SHA256={2}" -f $exe, $item.Length, $hash)
}

$skillItem = Get-Item $StageSkillPath
if ($skillItem.Length -le 0) {
    throw "Staging verification failed: empty skill file $StageSkillPath"
}
$skillHash = (Get-FileHash -Path $StageSkillPath -Algorithm SHA256).Hash
Write-Host ("  {0,-26} {1,10:N0} bytes  SHA256={2}" -f 'skills\SKILL.md', $skillItem.Length, $skillHash)

# 5. Optional WiX v4 MSI packaging
if ($PackageWix) {
    $wixLookup = Get-Command wix -ErrorAction SilentlyContinue | Select-Object -First 1
    $WixCmd = if ($wixLookup) { $wixLookup.Source } else { $null }
    if (-not $WixCmd) {
        $DotnetWix = Join-Path $env:USERPROFILE '.dotnet\tools\wix.exe'
        if (Test-Path $DotnetWix) {
            $WixCmd = $DotnetWix
            $DotnetRoot = Join-Path $env:USERPROFILE '.dotnet'
            if (-not $env:DOTNET_ROOT -and (Test-Path (Join-Path $DotnetRoot 'dotnet.exe'))) {
                $env:DOTNET_ROOT = $DotnetRoot
            }
        }
    }
    if (-not $WixCmd) {
        throw 'WiX v4 CLI (wix.exe) not found on PATH or in %USERPROFILE%\.dotnet\tools\wix.exe. Install with: dotnet tool install --global wix'
    }
    $WxsPath = Join-Path $RepoRoot 'packaging\wix\KeeperWindows.wxs'
    if (-not (Test-Path $WxsPath)) {
        throw "WiX source not found: $WxsPath"
    }
    $IconPath = Join-Path $RepoRoot 'crates\keeper-ui\src-tauri\icons\icon.ico'
    if (-not (Test-Path $IconPath)) {
        throw "Application icon not found: $IconPath"
    }
    New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
    $MsiOut = Join-Path $PackageDir "Keeper-$VersionSuffix-windows-x64.msi"
    Invoke-Checked -FilePath $WixCmd -Arguments @(
        'build',
        $WxsPath,
        '-arch', 'x64',
        '-d', "BinDir=$StageBinDir",
        '-d', "SkillDir=$StageSkillsDir",
        '-d', "IconPath=$IconPath",
        '-d', "Version=$MsiVersion",
        '-o', $MsiOut
    ) -WorkingDirectory $RepoRoot

    if (-not (Test-Path $MsiOut) -or (Get-Item $MsiOut).Length -le 0) {
        throw "WiX MSI output missing or empty: $MsiOut"
    }
    $msiHash = (Get-FileHash -Path $MsiOut -Algorithm SHA256).Hash
    Write-Host "Built WiX MSI: $MsiOut (SHA256=$msiHash)" -ForegroundColor Green
}

# 6. Optional portable Zip archive packaging
if ($PackageZip) {
    New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
    $ZipStageDir = Join-Path $StageDir 'zip-root'
    $ZipStageSkillsDir = Join-Path $ZipStageDir 'skills'
    if (Test-Path $ZipStageDir) {
        Remove-Item -Path $ZipStageDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $ZipStageSkillsDir -Force | Out-Null

    foreach ($exe in $AllExpectedExecutables) {
        Copy-Item -Path (Join-Path $StageBinDir $exe) -Destination (Join-Path $ZipStageDir $exe) -Force
    }
    Copy-Item -Path $StageSkillPath -Destination (Join-Path $ZipStageSkillsDir 'SKILL.md') -Force

    $ZipOut = Join-Path $PackageDir "Keeper-$VersionSuffix-windows-x64.zip"
    if (Test-Path $ZipOut) {
        Remove-Item -Path $ZipOut -Force
    }
    Compress-Archive -Path (Join-Path $ZipStageDir '*') -DestinationPath $ZipOut -CompressionLevel Optimal -Force

    if (-not (Test-Path $ZipOut) -or (Get-Item $ZipOut).Length -le 0) {
        throw "Portable Zip output missing or empty: $ZipOut"
    }
    $zipHash = (Get-FileHash -Path $ZipOut -Algorithm SHA256).Hash
    Write-Host "Built portable Zip: $ZipOut (SHA256=$zipHash)" -ForegroundColor Green
}

# 7. Optional NSIS installer packaging
if ($PackageNsis) {
    $MakensisCmd = (Get-Command makensis -ErrorAction Stop).Source
    $NsiPath = Join-Path $RepoRoot 'packaging\nsis\keeper.nsi'
    if (-not (Test-Path $NsiPath)) {
        throw "NSIS script not found: $NsiPath"
    }
    New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
    $NsisOut = Join-Path $PackageDir "KeeperSetup-$VersionSuffix-windows-x64.exe"
    Invoke-Checked -FilePath $MakensisCmd -Arguments @(
        "/DBIN_DIR=$StageBinDir",
        "/DSKILL_DIR=$StageSkillsDir",
        "/DPRODUCT_VERSION=$SemVer",
        "/DOUT_FILE=$NsisOut",
        $NsiPath
    ) -WorkingDirectory $RepoRoot

    if (-not (Test-Path $NsisOut) -or (Get-Item $NsisOut).Length -le 0) {
        throw "NSIS installer output missing or empty: $NsisOut"
    }
    $nsisHash = (Get-FileHash -Path $NsisOut -Algorithm SHA256).Hash
    Write-Host "Built NSIS installer: $NsisOut (SHA256=$nsisHash)" -ForegroundColor Green
}

Write-Host "`nBuild completed successfully." -ForegroundColor Green
