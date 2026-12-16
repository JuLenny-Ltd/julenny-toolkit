# Copy the JuLenny Toolkit scripts out of the install directory into
# a folder you can run and edit. Windows counterpart to linux/julenny-toolkit-scripts.
#
# The installer calls this with -Dest and -Workdir from its wizard pages. It is also
# safe to run standalone afterwards, which is how you get a second copy or refresh one:
#
#   & "$env:LOCALAPPDATA\Programs\julenny-toolkit\julenny-toolkit-scripts.ps1"
#
# TWO destinations, because the tree has two kinds of thing in it:
#
#   the SCRIPTS go to -Dest, a folder you own and can edit;
#   the SAMPLE DATA goes to <workdir>\samples\, because that is where the scripts and
#     the connector both look for it. A second copy beside the scripts could let a
#     stale fixture be run against a fresh one and return a correct-looking zero.
#
# There is no -Role. The scripts are one set: which side of a collaboration this
# machine is comes from the permission, so there is nothing to choose at install time.
#
# Windows PowerShell 5.1 compatible (no ternary, no null-coalescing).
[CmdletBinding()]
param(
    [string] $Dest = '',

    # Where the read-only copy lives. Defaults to the scripts folder next to this script, which
    # is where the installer puts it ({app}\scripts).
    [string] $Source = '',

    # The JuLenny working folder; sample data lands in its samples\ subfolder. Resolved
    # the same way the scripts and the connector resolve it when not given.
    [string] $Workdir = '',

    [switch] $Force,

    # Skip the confirmation prompt (used by the installer, and by CI).
    [switch] $Yes
)

$ErrorActionPreference = 'Stop'

function Write-Info    { param([string] $m) Write-Host $m -ForegroundColor DarkGray }
function Write-Ok      { param([string] $m) Write-Host $m -ForegroundColor Green }
function Fail          { param([string] $m) Write-Host "error: $m" -ForegroundColor Red; exit 1 }

# ---------- locate the source tree ----------
if ([string]::IsNullOrWhiteSpace($Source)) {
    $Source = Join-Path $PSScriptRoot 'scripts'
}
if (-not (Test-Path -LiteralPath $Source)) {
    Fail "example sources not found at $Source`nPass -Source to override."
}

$destDefault = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'julenny-scripts'

# ---------- destination ----------
if ([string]::IsNullOrWhiteSpace($Dest)) {
    $entered = Read-Host "Where should the scripts go? [$destDefault]"
    if ([string]::IsNullOrWhiteSpace($entered)) { $Dest = $destDefault } else { $Dest = $entered }
}
$Dest = [Environment]::ExpandEnvironmentVariables($Dest)

if (Test-Path -LiteralPath $Dest) {
    $existing = Get-ChildItem -LiteralPath $Dest -Force -ErrorAction SilentlyContinue
    if ($existing -and -not $Force) {
        Fail "$Dest exists and is not empty.`nPass -Force to replace it (the old copy is kept beside it), or choose a different folder."
    }
}

# ---------- working folder ----------
# Same resolution order as scripts\_core\lib.ps1 and mcp\src\tools\lib\paths.ts, so
# all three surfaces agree on where the samples are. Keep them in step.
if ([string]::IsNullOrWhiteSpace($Workdir)) {
    if ($env:JULENNY_WORKDIR) {
        $Workdir = $env:JULENNY_WORKDIR
    } else {
        try {
            $saved = (Get-ItemProperty -Path 'HKCU:\Software\JuLenny\Toolkit' -Name 'WorkDir' -ErrorAction Stop).WorkDir
            if ($saved -and "$saved".Trim()) { $Workdir = "$saved".Trim() }
        } catch {
            # No installer has run here, or the value was removed. Fall through.
        }
    }
    if ([string]::IsNullOrWhiteSpace($Workdir)) {
        $Workdir = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'julenny-workdir'
    }
}
$Workdir = [Environment]::ExpandEnvironmentVariables($Workdir)
$samplesDest = Join-Path $Workdir 'samples'

# ---------- replacing an existing copy ----------
# A non-empty destination (allowed only with -Force, which the installer always passes)
# is replaced cleanly: the old copy is moved aside, then the new one is copied into an
# empty folder. Copying over it left files that a newer version removed or renamed, and
# they could still be run. Moved aside, not deleted, because the scripts are the user's
# to edit. Twin of linux/julenny-toolkit-scripts.
$oldCopy = ''
if ((Test-Path -LiteralPath $Dest) -and (Get-ChildItem -LiteralPath $Dest -Force -ErrorAction SilentlyContinue)) {
    # Work from clean absolute paths, not the text as typed: "foo\.." is foo's parent, and
    # "foo\" would put the old copy at "foo\.old-...", inside the folder being moved.
    # Relative paths resolve against PowerShell's location; GetFullPath alone would use
    # the process folder, which can differ.
    $full = {
        param($p)
        $abs = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p)
        [System.IO.Path]::GetFullPath($abs).TrimEnd('\')
    }
    $destFull = & $full $Dest
    $homeFull = & $full ([Environment]::GetFolderPath('UserProfile'))
    $workFull = & $full $Workdir
    # Never move a folder that is more than a scripts copy.
    if ($destFull -eq [System.IO.Path]::GetPathRoot($destFull).TrimEnd('\') -or $destFull -ieq $homeFull -or
        $workFull -ieq $destFull -or $workFull.StartsWith("$destFull\", [StringComparison]::OrdinalIgnoreCase)) {
        Fail "Not replacing ${Dest}: it is your home folder or holds the working folder.`nChoose a folder that holds only the scripts."
    }
    $Dest = $destFull
    $oldCopy = "$Dest.old-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    # Two runs in the same second would reuse the name, and Move-Item onto an existing
    # folder moves the copy INSIDE it. Pick the next free name instead.
    $base = $oldCopy; $n = 2
    while (Test-Path -LiteralPath $oldCopy) { $oldCopy = "$base-$n"; $n++ }
}

# ---------- confirm ----------
if (-not $Yes) {
    Write-Host ""
    Write-Host "  scripts:      $Dest"
    if ($oldCopy) { Write-Host "  old copy:     moved to $oldCopy" }
    Write-Host "  sample data:  $samplesDest"
    Write-Host ""
    $ok = Read-Host "Proceed? [Y/n]"
    if ([string]::IsNullOrWhiteSpace($ok)) { $ok = 'Y' }
    if ($ok -notmatch '^[Yy]') { Write-Info "Cancelled. Nothing was copied."; exit 0 }
}

# ---------- copy the scripts ----------
# Copy everything, then drop what this machine cannot run. Pruning rather than
# enumerating what to include means a newly added shared file is picked up
# automatically instead of being silently left behind.
if ($oldCopy) {
    Move-Item -LiteralPath $Dest -Destination $oldCopy
    Write-Info "Previous copy moved to $oldCopy. Delete it once you have kept any changes you made there."
}
if (-not (Test-Path -LiteralPath $Dest)) {
    New-Item -ItemType Directory -Force -Path $Dest | Out-Null
}
Copy-Item -Path (Join-Path $Source '*') -Destination $Dest -Recurse -Force

function Remove-IfPresent {
    param([string] $Path)
    if (Test-Path -LiteralPath $Path) {
        Remove-Item -LiteralPath $Path -Recurse -Force -Confirm:$false
    }
}

# Nothing is pruned by side.
#
#   There is one numbered set of phase scripts, and each phase branches internally
#   on whichever role governs it.
#
#   NEITHER side profile is dropped, even though only one is used at a time. A
#   permission created in the other direction inside the same collaboration makes this
#   machine the other data role, and the scripts follow that by loading the other
#   profile mid-run. Deleting it would turn a supported case into a missing file.

# Drop the Linux scripts. Windows cannot run a .sh, and leaving them beside
# their .ps1 twins invites someone to try the wrong one.
Get-ChildItem -LiteralPath $Dest -Recurse -Filter *.sh -File |
    Remove-Item -Force -Confirm:$false
# The .env side profiles are the bash twins of the .ps1 ones; same reasoning.
Get-ChildItem -LiteralPath $Dest -Recurse -Filter *.env -File |
    Remove-Item -Force -Confirm:$false

# Record which toolkit these scripts came with. An upgrade replaces the toolkit but not
# this copy, and run.ps1 compares the two at every start, so an out-of-date copy says so
# instead of failing on an option the new toolkit no longer has. The installer puts the
# CLI beside this helper; otherwise use the one on PATH.
$cliExe = Join-Path $PSScriptRoot 'julenny-toolkit.exe'
if (-not (Test-Path -LiteralPath $cliExe)) {
    $onPath = Get-Command julenny-toolkit -ErrorAction SilentlyContinue
    $cliExe = if ($onPath) { $onPath.Source } else { '' }
}
if ($cliExe) {
    try {
        $ver = ((& $cliExe --version 2>$null | Select-Object -First 1) -split '\s+')[-1]
        if ($ver) {
            [System.IO.File]::WriteAllText((Join-Path $Dest '.toolkit-version'), "$ver`r`n", (New-Object System.Text.UTF8Encoding($false)))
        }
    } catch { }
}

# ---------- place the sample data in the working folder ----------
# Overwrite rather than skip. These are shipped fixtures, not the operator's own data,
# and a stale one is the failure this move exists to prevent. The operator's own files
# live flat at the top of the working folder and are never touched here.
$samplesSrc = Join-Path $Source 'samples'
Remove-IfPresent (Join-Path $Dest 'samples')   # never leave a second copy beside the scripts
if (Test-Path -LiteralPath $samplesSrc) {
    if (-not (Test-Path -LiteralPath $samplesDest)) {
        New-Item -ItemType Directory -Force -Path $samplesDest | Out-Null
    }
    Copy-Item -Path (Join-Path $samplesSrc '*') -Destination $samplesDest -Recurse -Force
    Write-Ok "Sample data installed to $samplesDest"
} else {
    Write-Info "No samples\ folder in $Source; skipping sample data."
}

# ---------- next steps ----------
Write-Host ""
Write-Ok "Scripts installed to $Dest"

# A command that can be pasted as-is. The scripts are one set at the top of $Dest for
# every function (the function comes from the permission picked), so there is no
# per-function folder to change into. Twin of linux/julenny-toolkit-scripts.
Write-Host ""
Write-Host "To start"
Write-Host "  cd `"$Dest`""
Write-Host "  .\run.ps1"
Write-Host ""
Write-Info "run.ps1 is menu-driven and resumes wherever you left off. It waits when it"
Write-Info "needs the other side to act. It does not ask which side you are, or which"
Write-Info "function to run: both come from the permission you pick."
Write-Info "Sample data for every function:   $samplesDest"
Write-Info "Expected answer for each sample:  README.md and SELF-TEST.md beside run.ps1"
Write-Host ""
Write-Info "To drive BOTH sides from this one host, give each shell its own working"
Write-Info "folder (`$env:JL_ROOT); see README.md."
