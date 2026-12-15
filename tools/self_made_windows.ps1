param(
    [string]$EvidenceDir = "",
    [switch]$Play,
    [switch]$HeadlessOnly,
    [switch]$FastBuild
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Root = Split-Path -Parent $PSScriptRoot
$Game = Join-Path $Root 'game'
if (!$EvidenceDir) { $EvidenceDir = Join-Path $Root 'local-evidence' }
$EvidenceDir = [IO.Path]::GetFullPath($EvidenceDir)
New-Item -ItemType Directory -Force $EvidenceDir | Out-Null
$Cache = Join-Path $env:LOCALAPPDATA 'NyerahWorks\SelfMadeRunner'
New-Item -ItemType Directory -Force $Cache | Out-Null
$Version = '4.5.1'
$GodotDir = Join-Path $Cache "godot-$Version"
$Godot = Join-Path $GodotDir "Godot_v$Version-stable_win64_console.exe"
if (!(Test-Path $Godot)) {
    $zip = Join-Path $Cache "godot-$Version.zip"
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/godotengine/godot-builds/releases/download/$Version-stable/Godot_v$Version-stable_win64.exe.zip" -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $GodotDir -Force
    Remove-Item $zip
}
if (!(Test-Path $Godot)) { throw "Godot console executable missing: $Godot" }
Write-Host "RUNNER $env:COMPUTERNAME | $env:PROCESSOR_IDENTIFIER"
& $Godot --version
if ($LASTEXITCODE -ne 0) { throw 'Godot version check failed' }
$Python = $null
foreach ($candidate in @('python.exe','py.exe')) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) {
        try {
            & $cmd.Source -c 'import sys; assert sys.version_info >= (3,9)' 2>$null
            if ($LASTEXITCODE -eq 0) { $Python = $cmd.Source; break }
        } catch {}
    }
}
if (!$Python) { throw 'Python 3.9+ is required on the Windows runner (python.exe or py.exe)' }
function Invoke-Logged {
    param([string]$Exe, [string[]]$Arguments, [string]$Log)
    $path = Join-Path $EvidenceDir $Log
    # Godot writes diagnostics on stderr. Preserve them while checking its actual exit code.
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $path | Out-Host
        $exit = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    if ($exit -ne 0) { throw "$Log failed with exit $exit" }
}
function Require-Log {
    param([string]$Log, [string[]]$Markers)
    $path = Join-Path $EvidenceDir $Log
    foreach ($m in $Markers) {
        if (!(Select-String -Path $path -SimpleMatch $m -Quiet)) { throw "$Log missing $m" }
    }
    if (Select-String -Path $path -Pattern 'SCRIPT ERROR|Parse Error|Error importing|Failed loading resource|Shader compilation failed|SHADER ERROR|WELD LAB FAIL|WELD POOL FAIL|WELD MASS FAIL|WORLD REGRESSION FAIL' -Quiet) {
        throw "$Log contains a validation error"
    }
}
$AssetScripts = @('fetch_assets.py','fetch_weld_visuals.py','grade_surfaces.py')
$AssetKey = (($AssetScripts | ForEach-Object { (Get-FileHash (Join-Path $PSScriptRoot $_) -Algorithm SHA256).Hash }) -join '').Substring(0,192)
# Cache by all three complete SHA256 values, with a short directory name.
$sha = [Security.Cryptography.SHA256]::Create()
try { $AssetKey = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($AssetKey))).Replace('-','') } finally { $sha.Dispose() }
$AssetCache = Join-Path $Cache "assets-$AssetKey"
$AssetDir = Join-Path $Game 'assets\generated'
if (Test-Path (Join-Path $AssetCache 'complete.flag')) {
    Write-Host 'ASSET CACHE HIT'
    New-Item -ItemType Directory -Force $AssetDir | Out-Null
    Copy-Item (Join-Path $AssetCache 'generated\*') $AssetDir -Recurse -Force
} else {
    Invoke-Logged $Python @('-u',(Join-Path $PSScriptRoot 'fetch_assets.py')) 'assets.log'
    Require-Log 'assets.log' @('ASSET INTEGRITY PASS')
    Invoke-Logged $Python @('-u',(Join-Path $PSScriptRoot 'fetch_weld_visuals.py')) 'weld-assets.log'
    Require-Log 'weld-assets.log' @('WELD VISUAL ASSETS PASS')
    $Pillow = Join-Path $Cache 'python-deps'
    Invoke-Logged $Python @('-m','pip','install','--disable-pip-version-check','--target',$Pillow,'Pillow==11.3.0') 'python-deps.log'
    $env:PYTHONPATH = $Pillow
    Invoke-Logged $Python @('-u',(Join-Path $PSScriptRoot 'grade_surfaces.py')) 'grade.log'
    New-Item -ItemType Directory -Force $AssetCache | Out-Null
    Copy-Item $AssetDir (Join-Path $AssetCache 'generated') -Recurse -Force
    Set-Content (Join-Path $AssetCache 'complete.flag') $AssetKey
}
Invoke-Logged $Godot @('--headless','--path',$Game,'--editor','--import','--quit') 'import.log'
# Check individual scripts even when editor import reports only a downstream preload error.
foreach ($script in @('weld_free_surface.gd','weld_solver.gd','weld_gpu_probe.gd','weld_phase_reference.gd','weld_stefan_check.gd','weld_gpu_endurance.gd','weld_fluid_check.gd','weld_flow3d_check.gd','weld_multigrid_check.gd','weld_surface_check.gd','weld_ripple_demo.gd','weld_volume_demo.gd','weld_hmi.gd','welding_lab.gd')) {
    Invoke-Logged $Godot @('--headless','--path',$Game,'--check-only','--script',"res://$script") "parse-$script.log"
    Require-Log "parse-$script.log" @()
}
Require-Log 'import.log' @()
Invoke-Logged $Python @('-u',(Join-Path $PSScriptRoot 'test_weld_reconstruction.py')) 'reconstruction.log'
Invoke-Logged $Python @('-u',(Join-Path $PSScriptRoot 'weld_reference.py')) 'reference.log'
Require-Log 'reference.log' @('WELD REFERENCE PASS')
Require-Log 'reconstruction.log' @('WELD RECONSTRUCTION PASS')
if ($FastBuild) {
    Invoke-Logged $Godot @('--headless','--path',$Game,'--quit-after','300','--','--quick-smoke') 'quick-smoke.log'
    Require-Log 'quick-smoke.log' @('WELD QUICK SMOKE PASS','GPU PROBE CPU PASS','GPU PHASE CPU PASS','STEFAN CPU PASS','FLUID CPU PASS','FLOW3D CPU PASS','MULTIGRID CPU PASS','SURFACE CPU PASS','RIPPLE CPU PASS','VOLUME LAB CPU PASS')
    Write-Host 'WINDOWS FAST BUILD PREFLIGHT PASS (full simulation regressions not run)'
    return
}
Invoke-Logged $Godot @('--headless','--path',$Game,'--quit-after','300','--','--smoke') 'smoke.log'
Invoke-Logged $Python @('-u',(Join-Path $PSScriptRoot 'weld_profile_audit.py'),(Join-Path $EvidenceDir 'smoke.log')) 'quality-audit.log'
Require-Log 'smoke.log' @('WELD LAB SMOKE PASS','WELD MASS PASS','WELD SOLIDIFICATION PASS','WELD THERMAL PASS','WELD TRAVEL PASS','WELD INERTIA PASS','WELD FINE SURFACE PASS','WELD HMI PASS','WELD LONG FEED PASS','WELD STOCK PASS','WELD FREEZE HISTORY PASS','WELD LOD PASS','WELD OPTICAL PASS','WELD MULTIPASS PASS','WELD OPERATOR AXES PASS','WELD KNOBS PASS','WELD BUTTER PASS','WELD CONTROLLER PASS','WELD SUBSTRATE PASS','WELD MOMENTUM PASS','WELD RADIANCE PASS','WELD PULSE PASS','WELD IMPERIAL PASS','WELD ARC MODEL PASS','WELD PIPE PASS','WELD BEVEL PASS','WELD PIPE ACTIVE PASS','WELD PIPE MESH PASS','WELD GROOVE CONTACT PASS','WELD RADIAL VOLUME PASS','WELD DEEP APPROACH PASS','WELD DEEP MULTIPASS PASS','WELD WET FACE PASS','WELD CONTACT ENERGY PASS','WELD FILLED OPTICS PASS','WELD OVERLAP BOUNDARY PASS','WELD SIDE FIXTURE PASS','WELD RESEARCH HEAT PASS','WELD SEEDED LAYER PASS','WELD GEOMETRY ALLOCATOR PASS','WELD GEOMETRY COMPARATOR PASS','WELD PARENT STOCK PASS','WELD STOCK120 PASS','WELD SURFACE HEAT PASS','WELD COUPLED HEAT PASS','WELD CURRENT SWEEP PASS','GPU PROBE CPU PASS','GPU PHASE CPU PASS','STEFAN CPU PASS','FLUID CPU PASS','FLOW3D CPU PASS','MULTIGRID CPU PASS','SURFACE CPU PASS','RIPPLE CPU PASS','VOLUME LAB CPU PASS')
if ($HeadlessOnly) {
    Write-Host 'WINDOWS HEADLESS VALIDATION PASS'
    return
}
if ($Play) {
    Write-Host 'Launching interactive game'
    & $Godot --path $Game --rendering-method mobile
    exit $LASTEXITCODE
}
Invoke-Logged $Godot @('--path',$Game,'--rendering-method','mobile','--resolution','640x295','--audio-driver','Dummy','--','--gpu-probe') 'gpu-probe.log'
# Informational: desktop GPU support is not an iOS release gate.
if (Select-String -Path (Join-Path $EvidenceDir 'gpu-probe.log') -SimpleMatch 'GPU PROBE COMPLETE' -Quiet) { Write-Host 'GPU COMPUTE PROBE PASS' } else { Write-Warning 'GPU compute probe did not pass; inspect gpu-probe.log' }
Invoke-Logged $Godot @('--path',$Game,'--rendering-method','mobile','--resolution','640x295','--audio-driver','Dummy','--','--gpu-phase') 'gpu-phase.log'
if (Select-String -Path (Join-Path $EvidenceDir 'gpu-phase.log') -SimpleMatch 'GPU PHASE COMPLETE' -Quiet) { Write-Host 'GPU PHASE DEVICE PASS' } else { Write-Warning 'GPU phase diagnostic did not pass; inspect gpu-phase.log' }
Invoke-Logged $Godot @('--path',$Game,'--rendering-method','mobile','--resolution','640x295','--audio-driver','Dummy','--','--visual','--shader-check') 'shader-check.log'
Require-Log 'shader-check.log' @('WELD SHADER PREFLIGHT FRAME','WELD CAMERA PASS','WELD TORCH PASS')
Get-ChildItem $EvidenceDir -Filter 'weld-*.png' | Remove-Item -Force
Invoke-Logged $Godot @('--path',$Game,'--rendering-method','mobile','--resolution','1280x590','--audio-driver','Dummy','--','--visual',"--visual-dir=$EvidenceDir") 'render.log'
Require-Log 'render.log' @('WELD LAB VISUAL PASS','WELD HDRI PASS','WELD PBR PASS','WELD REFLECTION PASS','WELD TORCH PASS')
$shots = @(Get-ChildItem $EvidenceDir -Filter 'weld-*.png')
if ($shots.Count -ne 11) { throw "Expected 11 screenshots, got $($shots.Count)" }
foreach ($shot in $shots) { if ($shot.Length -lt 10000) { throw "Invalid screenshot: $($shot.Name)" } }
if (@(Select-String -Path (Join-Path $EvidenceDir 'render.log') -SimpleMatch 'WELD MODEL PASS').Count -ne 5) { throw 'Workshop model count mismatch' }
Write-Host "WINDOWS VISUAL VALIDATION PASS: $($shots.Count) screenshots, $EvidenceDir"
