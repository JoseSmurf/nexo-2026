$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$readmePath = Join-Path $repoRoot "README.md"
$vsDevCmd = $null

function Resolve-VsDevCmd {
    if ($env:VSDEVCMD_BAT -and (Test-Path $env:VSDEVCMD_BAT)) {
        return $env:VSDEVCMD_BAT
    }

    $candidates = @(
        "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\Tools\VsDevCmd.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\Tools\VsDevCmd.bat"
    )

    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) {
            return $candidate
        }
    }

    return $null
}

function Invoke-InRepoCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command
    )

    $fullCommand = if ($vsDevCmd -and (Test-Path $vsDevCmd)) {
        "`"$vsDevCmd`" -arch=x64 -host_arch=x64 && cd /d `"$repoRoot`" && $Command"
    } else {
        "cd /d `"$repoRoot`" && $Command"
    }

    $output = cmd /c "$fullCommand 2>&1"
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed (exit=$LASTEXITCODE): $Command`n$output"
    }
    return ($output | Out-String)
}

$vsDevCmd = Resolve-VsDevCmd

if (-not (Test-Path $readmePath)) {
    throw "README.md not found at $readmePath"
}

$readmeText = Get-Content $readmePath -Raw

$rustMatch = [regex]::Match($readmeText, "(?m)^- Rust tests: ([0-9]+)\r?$")
$juliaMatch = [regex]::Match($readmeText, "(?m)^- Julia tests: ([0-9]+)\r?$")
$zigMatch = [regex]::Match($readmeText, "(?m)^- Zig tests: ([0-9]+)\r?$")
$totalMatch = [regex]::Match($readmeText, "(?m)^- Total tests: ([0-9]+)\r?$")

if (-not ($rustMatch.Success -and $juliaMatch.Success -and $zigMatch.Success -and $totalMatch.Success)) {
    throw "README test counters not found or malformed."
}

$readmeRust = [int]$rustMatch.Groups[1].Value
$readmeJulia = [int]$juliaMatch.Groups[1].Value
$readmeZig = [int]$zigMatch.Groups[1].Value
$readmeTotal = [int]$totalMatch.Groups[1].Value

if (-not [regex]::IsMatch($readmeText, "(?m)^[\s]*-[\s]*BLAKE3 \+ SHAKE256")) {
    throw "README tech stack hash line is missing or outdated."
}

if ([regex]::IsMatch($readmeText, "(?m)^[\s]*-[\s]*BLAKE3 \+ SHA3-256")) {
    throw "README still contains deprecated runtime tech stack line with SHA3-256."
}

# Single source of truth, mirroring check_readme_consistency.sh:
# version lives in Cargo.toml; counters are measured by running each suite.
$cargoToml = Get-Content (Join-Path $repoRoot "Cargo.toml") -Raw
$cargoVersionMatch = [regex]::Match($cargoToml, "(?ms)^\[package\].*?^version\s*=\s*`"([^`"]+)`"")
if (-not $cargoVersionMatch.Success) { throw "Could not parse [package] version from Cargo.toml." }
$cargoVersion = $cargoVersionMatch.Groups[1].Value
$readmeVersionMatch = [regex]::Match($readmeText, "(?m)^- Version: ([0-9]+\.[0-9]+\.[0-9]+)\r?$")
if (-not $readmeVersionMatch.Success) { throw "README version line not found or malformed." }
if ($readmeVersionMatch.Groups[1].Value -ne $cargoVersion) {
    throw "Version drift: README Version=$($readmeVersionMatch.Groups[1].Value) but Cargo.toml version=$cargoVersion"
}
$changelogText = Get-Content (Join-Path $repoRoot "CHANGELOG.md") -Raw
$changelogMatch = [regex]::Match($changelogText, "(?m)^## v([0-9]+\.[0-9]+\.[0-9]+)")
if (-not $changelogMatch.Success -or $changelogMatch.Groups[1].Value -ne $cargoVersion) {
    throw "Version drift: CHANGELOG.md first heading does not match Cargo.toml version=$cargoVersion"
}
$versionDocs = @($readmePath) + @(Get-ChildItem $repoRoot -Filter "RELEASE_PLAN_*.md" | ForEach-Object FullName) + @(Get-ChildItem $repoRoot -Filter "NEXO_*.md" | ForEach-Object FullName) + @(Get-ChildItem (Join-Path $repoRoot "docs"), (Join-Path $repoRoot "examples") -Recurse -Filter *.md | ForEach-Object FullName) + @((Join-Path $repoRoot "nexo_ui\README.md"))
foreach ($doc in $versionDocs) {
    if (-not (Test-Path $doc)) { continue }
    foreach ($m in [regex]::Matches((Get-Content $doc -Raw), "\bv[0-9]+\.[0-9]+\.[0-9]+\b")) {
        if ($m.Value -ne "v$cargoVersion") { throw "Version drift: $doc claims $($m.Value) but Cargo.toml version=$cargoVersion" }
    }
}
foreach ($plan in Get-ChildItem $repoRoot -Filter "RELEASE_PLAN_v*.md") {
    if ($plan.Name -ne "RELEASE_PLAN_v$cargoVersion.md") { throw "Version drift: $($plan.Name) but Cargo.toml version=$cargoVersion" }
}
Write-Host "Version consistency check passed (Cargo.toml version=$cargoVersion)."

$rustListText = Invoke-InRepoCapture -Command "cargo test --all-features -- --list"
$actualRust = [int]([regex]::Matches($rustListText, "(?m): test\r?$").Count)
$zigOutputText = Invoke-InRepoCapture -Command "cd tools\zig && zig test src/verify.zig"
$zigMatch = [regex]::Match($zigOutputText, "(?m)^All ([0-9]+) tests passed\.")
if (-not $zigMatch.Success) { throw "Could not parse Zig test total from zig test output.`n$zigOutputText" }
$actualZig = [int]$zigMatch.Groups[1].Value

if (-not (Get-Command julia -ErrorAction SilentlyContinue)) {
    throw "julia command not found; cannot validate Julia test total."
}

$juliaOutputText = Invoke-InRepoCapture -Command "julia --project=./julia julia/test/runtests.jl"
# Sum EVERY top-level Test Summary total, not just the first testset.
$juliaSummaryMatches = [regex]::Matches($juliaOutputText, "(?m)\|\s*[0-9]+(?:\s+[0-9]+)*\s+([0-9]+)\s+[0-9.]+s\s*\r?$")
if ($juliaSummaryMatches.Count -eq 0) {
    Write-Host $juliaOutputText
    throw "Could not parse any Julia Test Summary total from julia/test/runtests.jl output."
}
$actualJulia = [int](($juliaSummaryMatches | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Sum).Sum)

$actualTotal = $actualRust + $actualJulia + $actualZig

Write-Host "README counters: rust=$readmeRust julia=$readmeJulia zig=$readmeZig total=$readmeTotal"
Write-Host "Actual counters: rust=$actualRust julia=$actualJulia zig=$actualZig total=$actualTotal"

if ($readmeRust -ne $actualRust) {
    throw "Mismatch: README Rust tests=$readmeRust but actual=$actualRust"
}
if ($readmeJulia -ne $actualJulia) {
    throw "Mismatch: README Julia tests=$readmeJulia but actual=$actualJulia"
}
if ($readmeZig -ne $actualZig) {
    throw "Mismatch: README Zig tests=$readmeZig but actual=$actualZig"
}
if ($readmeTotal -ne $actualTotal) {
    throw "Mismatch: README Total tests=$readmeTotal but actual=$actualTotal"
}

Write-Host "README consistency check passed."
