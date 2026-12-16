# Shared helper library for the _core collaboration driver. PowerShell twin of
# lib.sh, for the Windows scripts path.
#
# Dot-source it on its own; it loads the side profile itself:
#   . "$PSScriptRoot\lib.ps1"
#
# ============================================================================
# PORT STATUS: this library is COMPLETE. Every function lib.sh exposes has a
# twin here, including releaser_flow and viewer_flow with all their output
# layouts (scalar, packed-real-vector, pair-list, binary-indicator, and the
# hash-bucket resolve path).
#
# Still to do elsewhere in the port: the numbered phase scripts, run.ps1, and
# the per-scenario bootstraps.
#
# Deliberately NOT ported: migrate_legacy_workdir_if_needed. It migrates a
# pre-refactor workdir layout that only ever existed on Linux; the Windows
# scripts path is new, so there is nothing to migrate from.
# ============================================================================
#
# Differences from lib.sh, all deliberate:
#
#   * UI goes to Write-Host; values come back as return values. lib.sh sends all
#     UI to stderr so $(...) captures only the value. PowerShell returns objects,
#     so that split is unnecessary.
#   * The API wrapper returns PARSED objects (Invoke-JlApi) or writes bytes to a
#     file (Save-JlApiFile), rather than mirroring curl's flags. Callers use
#     property access instead of piping to jq.
#   * config.env keeps the bash KEY="value" format and is parsed by hand.
#     PowerShell cannot source a bash file, and inventing a second format would
#     mean the docs no longer describe what is on disk.
#
# Windows PowerShell 5.1 compatible: no ternary, no null-coalescing, no
# null-conditional. Binary file I/O goes through [System.IO.File] rather than
# Get-Content/Set-Content, which mangle bytes.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Invoke-WebRequest's progress bar costs more than the transfer on small calls.
$ProgressPreference = 'SilentlyContinue'

# Some Windows PowerShell 5.1 installs still default to TLS 1.0/1.1, which the
# platform refuses. Opt in explicitly rather than relying on the machine default.
try {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

# The side profile is loaded further down, once the path layout below has given us
# somewhere to look the side up. See "Which side of the collaboration this machine is".

# ============================================================================
# Paths
# ============================================================================
# Where _core itself lives. Captured while this file is being dot-sourced, so it
# points at _core rather than at whichever phase script did the dot-sourcing.
# Used to locate recipe\recipe-encode.mjs.
$script:JL_CORE_DIR = $PSScriptRoot

# ONE working folder on this machine, shared with the connector. Holds:
#   <your data files>           CSVs and other inputs, flat at the top.
#   signing\                    Ed25519 signing keys (account-scoped,
#                               scheme-agnostic). Reused across collaborations.
#   collabs\<jointKeyId>\       Per-collaboration state: config.env, keys\,
#                               envelopes\, peer\, function-def.json.
#   CURRENT                     Plain text file holding the joint key id of the
#                               most recently activated collab.
#
# There is ONE root, resolved the SAME WAY by the scripts, the connector (the MCP server)
# and the installers, so a collaboration started on one surface can be continued on the
# other without copying key material by hand:
#
#   1. JL_ROOT             - test override; keeps two sides apart on one machine
#   2. JULENNY_WORKDIR     - the folder the user picked at install time (also the
#                            variable the connector has always read)
#   3. the saved setting   - HKCU\Software\JuLenny\Toolkit\WorkDir, written by the
#                            installer ($XDG_CONFIG_HOME/julenny/workdir on Linux)
#   4. %USERPROFILE%\julenny-workdir
#
# Your own data files live flat at the top of this folder: the connector accepts plain
# file names only, so that is where it looks for them.
#
# Keep this list in step with mcp/src/tools/lib/paths.ts and scripts/_core/lib.sh. A
# mismatch does not fail loudly - each surface simply works in a different folder and
# reports that the other one's files are not there.
function Get-JlResolvedRoot {
    if ($env:JL_ROOT)         { return $env:JL_ROOT }
    if ($env:JULENNY_WORKDIR) { return $env:JULENNY_WORKDIR }
    try {
        $saved = (Get-ItemProperty -Path 'HKCU:\Software\JuLenny\Toolkit' `
                                   -Name 'WorkDir' -ErrorAction Stop).WorkDir
        if ($saved -and "$saved".Trim()) { return "$saved".Trim() }
    } catch {
        # No installer has run on this machine, or the value was removed. Fall through
        # to the default rather than failing: the scripts must work from a git checkout.
    }
    return (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'julenny-workdir')
}
$script:JL_ROOT = Get-JlResolvedRoot
$script:JL_SIGNING_DIR    = Join-Path $script:JL_ROOT 'signing'
$script:JL_SIGNING_SECRET = Join-Path $script:JL_SIGNING_DIR 'signing_secret_key.bin'
$script:JL_SIGNING_PUBLIC = Join-Path $script:JL_SIGNING_DIR 'signing_public_key.bin'
$script:JL_COLLABS_DIR    = Join-Path $script:JL_ROOT 'collabs'
# The API key is account-scoped, like the signing key, not collaboration-scoped. It used
# to live only in each collaboration's config.env, so every new collaboration asked for
# it again AND left another copy of a live key on disk. Remembered here once instead.
$script:JL_ACCOUNT_CONFIG = Join-Path $script:JL_ROOT 'account.env'
$script:JL_CURRENT_FILE   = Join-Path $script:JL_ROOT 'CURRENT'

# ============================================================================
# Which side of the collaboration this machine is
# ============================================================================
# The side profile supplies the peer label, the permission API view, the peer
# collaboration-id field and the default secret-share filename.
#
# The caller cannot dot-source it, because a single numbered set of phase scripts
# serves both sides, so the side is resolved here instead, in this order:
#
#   1. JULENNY_OUR_SIDE, set by the scenario bootstrap and inherited by run.ps1.
#   2. The active collaboration's config.env, which records it. This is what keeps a
#      numbered script runnable on its own, the way they are documented to be.
#   3. Nothing. Then say so rather than guess: the wrong side lists the peer's
#      permissions and looks for local files under the other side's names.
#
# This is the DATA role (owner / consumer). Which half of the KEY CEREMONY this machine
# runs is a separate question with a separate answer - see Get-JlKeysetupRoleForConfig.
#
# Twin of the same block in lib.sh.
function Get-JlSideFromActiveConfig {
    if (-not (Test-Path -LiteralPath $script:JL_CURRENT_FILE)) { return '' }
    $jk = (Get-Content -LiteralPath $script:JL_CURRENT_FILE -TotalCount 1)
    if (-not $jk) { return '' }
    $jk = "$jk".Trim()
    if (-not $jk) { return '' }
    $cfg = Join-Path (Join-Path $script:JL_COLLABS_DIR $jk) 'config.env'
    if (-not (Test-Path -LiteralPath $cfg)) { return '' }
    foreach ($line in (Get-Content -LiteralPath $cfg)) {
        if ($line -match '^JULENNY_OUR_SIDE=(.*)$') {
            return $matches[1].Trim().Trim('"').Trim("'")
        }
    }
    return ''
}

# Any labels a scenario set before we got here, recorded so a later profile switch can
# still honour them. The profiles only set JL_OUR_LABEL when it is not already set, so
# without this a switch would keep the FIRST profile's defaults: the side would change
# and the names printed beside it would not.
$script:JL_SCENARIO_OUR_LABEL = ''
$script:JL_SCENARIO_PEER_LABEL = ''
if (Get-Variable -Name JL_OUR_LABEL  -Scope Script -ErrorAction SilentlyContinue) { $script:JL_SCENARIO_OUR_LABEL  = $script:JL_OUR_LABEL }
if (Get-Variable -Name JL_PEER_LABEL -Scope Script -ErrorAction SilentlyContinue) { $script:JL_SCENARIO_PEER_LABEL = $script:JL_PEER_LABEL }

# Which side's profile is currently loaded. Tracked separately from JULENNY_OUR_SIDE,
# which config.env can change under us when a permission runs the other way round.
$script:JL_PROFILE_SIDE = ''

function Import-JlSideProfile {
    param([string] $Side)
    if ($script:JL_SCENARIO_OUR_LABEL) {
        $script:JL_OUR_LABEL = $script:JL_SCENARIO_OUR_LABEL
    } else {
        Remove-Variable -Name JL_OUR_LABEL -Scope Script -ErrorAction SilentlyContinue
    }
    if ($script:JL_SCENARIO_PEER_LABEL) {
        $script:JL_PEER_LABEL = $script:JL_SCENARIO_PEER_LABEL
    } else {
        Remove-Variable -Name JL_PEER_LABEL -Scope Script -ErrorAction SilentlyContinue
    }
    . (Join-Path (Join-Path $script:JL_CORE_DIR 'sides') "$Side.ps1")
    $script:JL_PROFILE_SIDE = $Side
    $script:JL_SIDE_KNOWN = $true
}

# NO SIDE YET is a legitimate state, not an error.
#
# On a first run there is no collaboration on this machine and no permission has been
# picked, so nothing can say which side we are. Nothing needs to: the collaboration and
# permission pickers list both directions, and the answer arrives with the permission.
# The operator is never asked which side this is, because picking a permission
# answers it.
#
# In this state the labels are neutral, so no prompt claims to know something it does
# not, and JL_SIDE_KNOWN is false so callers can word themselves accordingly. The side
# profile's other values are not needed before a permission exists.
$script:JL_SIDE_KNOWN = $false

function Import-JlNeutralSide {
    if ($script:JL_SCENARIO_OUR_LABEL)  { $script:JL_OUR_LABEL  = $script:JL_SCENARIO_OUR_LABEL }  else { $script:JL_OUR_LABEL  = 'you' }
    if ($script:JL_SCENARIO_PEER_LABEL) { $script:JL_PEER_LABEL = $script:JL_SCENARIO_PEER_LABEL } else { $script:JL_PEER_LABEL = 'the other party' }
    $script:JL_ROLE_LABEL        = 'side not determined yet'
    $script:JL_PEER_ROLE_LABEL   = 'side not determined yet'
    $script:JL_SECRET_SHARE_FILE = ''
    $script:JL_DEFAULT_KEYSETUP_ROLE = ''
    $script:JL_PERM_VIEW         = ''
    $script:JL_PEER_COLLAB_FIELD = ''
    $script:JULENNY_OUR_SIDE     = ''
    $script:JL_PROFILE_SIDE      = ''
    $script:JL_SIDE_KNOWN        = $false
}

if (-not (Get-Variable -Name JL_PEER_LABEL -Scope Script -ErrorAction SilentlyContinue)) {
    $jlSide = ''
    if ($env:JULENNY_OUR_SIDE) { $jlSide = $env:JULENNY_OUR_SIDE }
    if (-not $jlSide) { $jlSide = Get-JlSideFromActiveConfig }
    if (-not $jlSide) {
        Import-JlNeutralSide
    } elseif ($jlSide -ne 'data-owner' -and $jlSide -ne 'data-consumer') {
        throw "JULENNY_OUR_SIDE must be data-owner or data-consumer, got '$jlSide'"
    } else {
        $env:JULENNY_OUR_SIDE = $jlSide
        Import-JlSideProfile $jlSide
    }
}

# Overrides, both normally unset. JL_SCENARIO names the sample family explicitly, for a
# function whose name falls outside the convention Get-JlScenario relies on;
# JL_DATA_DIR replaces the sample folder outright.
$script:JL_SCENARIO = ''
if ($env:JL_SCENARIO) { $script:JL_SCENARIO = $env:JL_SCENARIO }
$script:JL_DATA_DIR = ''
if ($env:JL_DATA_DIR) { $script:JL_DATA_DIR = $env:JL_DATA_DIR }

# The SCENARIO this run belongs to: the family of functions that share sample data.
#
# Derived from the function the permission pinned, by dropping the variant suffix:
#
#     joint-record-overlap-count      -> joint-record-overlap
#     rule-based-cross-match-itemized -> rule-based-cross-match
#     federated-average               -> federated-average
#
# Nothing has to be TOLD which scenario it is running. Asking the operator (or a
# per-scenario folder) for it would ask for something the permission already says.
#
# Returns '' before 00-init has fetched the function definition.
function Get-JlScenario {
    if ($script:JL_SCENARIO) { return $script:JL_SCENARIO }
    if (-not $script:JL_WORKDIR) { return '' }
    $fnDef = Join-Path $script:JL_WORKDIR 'function-def.json'
    if (-not (Test-Path -LiteralPath $fnDef)) { return '' }
    try {
        $def = Get-Content -LiteralPath $fnDef -Raw | ConvertFrom-Json
    } catch { return '' }
    if (-not (Test-JlHasProperty $def 'slug')) { return '' }
    $slug = "$($def.slug)"
    if (-not $slug) { return '' }
    foreach ($suffix in @('-count', '-itemized')) {
        if ($slug.EndsWith($suffix)) { $slug = $slug.Substring(0, $slug.Length - $suffix.Length) }
    }
    return $slug
}

# Where this scenario's sample files for THIS side live.
#
#     <workdir>\samples\<scenario>\<data-owner or data-consumer>\
#
# Not in the script tree, for two reasons. A copy there would be a SECOND copy: the
# connector works in the working folder and could not see it, and a stale file in the
# script tree could be run against a fresh one on the other side and return a
# correct-looking 0. And nothing can name the folder up front, because BOTH halves of
# the path - the scenario and the side - are things the permission decides.
#
# JL_DATA_DIR still wins if it is set, which is how a test or an operator with files
# elsewhere points somewhere else.
#
# Returns '' when either half is still unknown; callers treat that as "no sample
# folder", which is the same as an empty one.
function Get-JlDataDir {
    if ($script:JL_DATA_DIR) { return $script:JL_DATA_DIR }
    $scenario = Get-JlScenario
    if (-not $scenario) { return '' }
    if ($script:JULENNY_OUR_SIDE -ne 'data-owner' -and $script:JULENNY_OUR_SIDE -ne 'data-consumer') { return '' }
    return (Join-Path (Join-Path (Join-Path $script:JL_ROOT 'samples') $scenario) $script:JULENNY_OUR_SIDE)
}

# Per-collab paths. Set-JlActiveJointKey fills these in; empty until a joint key
# is chosen (00-init) or resolved at load time.
$script:JL_WORKDIR  = ''
$script:JL_CONFIG   = ''
$script:JL_KEYS_DIR = ''
$script:JL_ENV_DIR  = ''
$script:JL_PEER_DIR = ''

# Session values read out of config.env by Import-JlSession.
$script:JULENNY_API_KEY       = ''
$script:JULENNY_API_BASE      = ''
$script:JULENNY_PROJECT_ID    = ''
$script:JULENNY_PERMISSION_ID = ''
$script:JULENNY_SIGNING_SECRET = ''
# The keysetup role. Declared empty because run.ps1 asks which half of the ceremony
# this machine runs before Import-JlSession has read config.env, and Set-StrictMode
# makes reading a never-set variable a terminating error rather than an empty string.
# Empty reads as "not the lead", which is the safe way round: the lead goes first, so
# a wrong "yes" would publish a round out of order, while a wrong "no" only waits.
$script:JULENNY_ROLE          = ''

# ============================================================================
# Output
# ============================================================================
# Local time of the machine running the script, prefixed on every log line so
# logs from the two sides can be correlated.
# Does $Object have a property called $Name?
#
# Do NOT write $Object.PSObject.Properties.Name -contains 'x'. When the object has
# ZERO properties - an API returning {} - member enumeration on the empty property
# collection cannot find 'Name', and StrictMode turns that into a TERMINATING
# error. The guard written to be safe becomes the crash, and it only fires on a
# first run, when nothing has been declared yet.
# POST a hand-built multipart body.
#
# Windows PowerShell 5.1 mangles a byte[] passed to Invoke-RestMethod -Body when
# -ContentType is set: the array goes through string encoding and every non-ASCII
# byte is corrupted, so the server sees a body it cannot parse ("Failed to parse
# body as FormData") and returns 500. Proven by sending byte-identical bodies two
# ways: curl got 201, Invoke-RestMethod -Body got 500.
#
# -InFile sends the bytes verbatim, so write the body out and post the file.
# The server's explanation, not just its status code.
#
# Windows PowerShell 5.1 surfaces only "(402) Payment Required" in
# $_.Exception.Message and leaves the JSON body on the response stream. That body
# is the difference between "your plan has ended" and "storage limit reached",
# which is the whole answer, so read it.
function Get-JlHttpErrorDetail {
    param($ErrorRecord)
    $detail = "$($ErrorRecord.Exception.Message)"
    $body = ''

    # PowerShell has ALREADY consumed the response stream by the time the error
    # record reaches us, so GetResponseStream() reads empty. The body is kept on
    # ErrorDetails.Message instead. Try that first, and fall back to the stream
    # for hosts that populate one and not the other.
    try {
        if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
            $body = "$($ErrorRecord.ErrorDetails.Message)"
        }
    } catch { }
    if (-not $body) {
        try {
            $resp = $ErrorRecord.Exception.Response
            if ($resp) {
                $stream = $resp.GetResponseStream()
                if ($stream) {
                    if ($stream.CanSeek) { $stream.Position = 0 }
                    $reader = New-Object System.IO.StreamReader($stream)
                    $body = $reader.ReadToEnd()
                    $reader.Dispose()
                }
            }
        } catch { }
    }
    if ($body) {
        $msg = $body
        try {
            $parsed = $body | ConvertFrom-Json
            if (Test-JlHasProperty $parsed 'error')       { $msg = $parsed.error }
            elseif (Test-JlHasProperty $parsed 'message') { $msg = $parsed.message }
        } catch { }
        $detail = "$detail - $msg"
    }
    return $detail
}

function Invoke-JlMultipartPost {
    param(
        [Parameter(Mandatory = $true)][string] $Uri,
        [Parameter(Mandatory = $true)][byte[]] $Body,
        [Parameter(Mandatory = $true)][string] $Boundary,
        [hashtable] $Headers = @{}
    )
    $tmp = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "jl-multipart-$([System.Guid]::NewGuid().ToString('N')).bin")
    try {
        [System.IO.File]::WriteAllBytes($tmp, $Body)
        return Invoke-RestMethod -Method POST -Uri $Uri -Headers $Headers `
                   -ContentType "multipart/form-data; boundary=$Boundary" `
                   -InFile $tmp -ErrorAction Stop
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

function Test-JlHasProperty {
    param($Object, [string] $Name)
    if ($null -eq $Object) { return $false }
    foreach ($p in $Object.PSObject.Properties) { if ($p.Name -eq $Name) { return $true } }
    return $false
}

# Number of permissions the platform reports for a collaboration. The API renamed
# this field to grantCount; older builds returned permissionCount. Read either.
function Get-JlGrantCount {
    param($Project)
    foreach ($field in 'grantCount', 'permissionCount') {
        if (Test-JlHasProperty $Project $field) { return [int]("0" + "$($Project.$field)") }
    }
    return 0
}

function Get-JlTimestamp { return (Get-Date -Format 'HH:mm:ss') }

function Write-JlInfo {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Message)
    Write-Host ("[{0}] " -f (Get-JlTimestamp)) -NoNewline
    Write-Host "[info]  " -ForegroundColor Blue -NoNewline
    Write-Host ($Message -join ' ')
}

function Write-JlSuccess {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Message)
    Write-Host ("[{0}] " -f (Get-JlTimestamp)) -NoNewline
    Write-Host "[ok]    " -ForegroundColor Green -NoNewline
    Write-Host ($Message -join ' ')
}

function Write-JlWarn {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Message)
    Write-Host ("[{0}] " -f (Get-JlTimestamp)) -NoNewline
    Write-Host "[warn]  " -ForegroundColor Yellow -NoNewline
    Write-Host ($Message -join ' ')
}

function Write-JlErr {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Message)
    Write-Host ("[{0}] " -f (Get-JlTimestamp)) -NoNewline
    Write-Host "[err]   " -ForegroundColor Red -NoNewline
    Write-Host ($Message -join ' ')
}

# Terminates the script. Mirrors lib.sh's die.
function Stop-JlWithError {
    param([Parameter(Mandatory = $true)][string] $Message)
    Write-JlErr $Message
    exit 1
}

function Write-JlStep {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Message)
    Write-Host ""
    Write-Host ("==> " + ($Message -join ' ')) -ForegroundColor White
}

# ---- waiting (twins in lib.sh) ----
# Every wait looks the same: the message once, then one dot per unsuccessful check on a
# single line. Checks are 15 seconds apart and there is no time limit; Ctrl+C stops.
# Call Complete-JlWait before printing anything else, so the dot line is finished first.
$script:JL_WAIT_DOTS = $false

function Start-JlWait {
    param([Parameter(Mandatory = $true)][string] $Message)
    Write-JlInfo $Message
    Write-JlInfo "(Checking every 15 seconds. Ctrl+C stops; running this again picks up where it left off.)"
    $script:JL_WAIT_DOTS = $false
}

function Write-JlWaitDot {
    if (-not $script:JL_WAIT_DOTS) { Write-Host '  ' -NoNewline }
    Write-Host '.' -NoNewline
    $script:JL_WAIT_DOTS = $true
}

function Complete-JlWait {
    if ($script:JL_WAIT_DOTS) { Write-Host '' }
    $script:JL_WAIT_DOTS = $false
}

function Write-JlWaitMessage {
    param([Parameter(Mandatory = $true)][string] $Message)
    Write-Host ""
    Write-Host "------------------------------------------------" -ForegroundColor Yellow
    Write-Host ("  WAITING ON THE OTHER SIDE ({0})" -f $script:JL_PEER_LABEL) -ForegroundColor Yellow
    Write-Host "------------------------------------------------" -ForegroundColor Yellow
    Write-Host "  $Message"
    Write-Host ""
}

# ============================================================================
# Prompts
# ============================================================================
function Read-JlValue {
    param(
        [Parameter(Mandatory = $true)][string] $Prompt,
        [string] $Default = ''
    )
    if ([string]::IsNullOrEmpty($Default)) {
        $answer = Read-Host $Prompt
    } else {
        $answer = Read-Host ("{0} [{1}]" -f $Prompt, $Default)
        if ([string]::IsNullOrWhiteSpace($answer)) { $answer = $Default }
    }
    return $answer
}

# Reads without echoing. Returns plain text: the value goes straight into
# config.env and an API header, so a SecureString would only be theatre.
function Read-JlSecret {
    param([Parameter(Mandatory = $true)][string] $Prompt)

    # Say up front that nothing will appear. A silent prompt with no echo and no
    # confirmation looks like a frozen terminal, and the operator cannot tell
    # whether a paste registered.
    Write-Host "  (input is hidden - paste or type, then press Enter)" -ForegroundColor DarkGray

    $secure = Read-Host $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $value = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }

    # Confirm receipt without revealing the value.
    if ([string]::IsNullOrEmpty($value)) {
        Write-JlWarn "Nothing received. If you pasted, the terminal may not have accepted it - try again."
    } elseif ($value.StartsWith('sk_live_')) {
        Write-JlSuccess "Received $($value.Length) characters, starting 'sk_live_'."
    } else {
        Write-JlInfo "Received $($value.Length) characters."
    }

    return $value
}

# Offers this scenario's sample files for THIS side for one-key selection, with
# 'o' for a free-text path. Returns the chosen path.
function Select-JlDataFile {
    param(
        [Parameter(Mandatory = $true)][string] $Prompt,
        [string] $DefaultPath = ''
    )
    $dataDir = Get-JlDataDir

    $files = @()
    if ($dataDir -and (Test-Path -LiteralPath $dataDir)) {
        $files = @(Get-ChildItem -LiteralPath $dataDir -File | Sort-Object Name)
    }

    Write-Host ""
    if ($files.Count -gt 0) {
        Write-JlInfo "Files available in ${dataDir}:"
        for ($i = 0; $i -lt $files.Count; $i++) {
            Write-Host ("  [{0}] {1}" -f ($i + 1), $files[$i].Name)
        }
    } else {
        Write-JlInfo "No files found under $dataDir."
    }
    Write-Host "  o) Other (type a path)"
    Write-Host ""

    if ($files.Count -eq 0) {
        $choice = 'o'
        Write-JlInfo "No files in data\; defaulting to 'o' (type a path)."
    } else {
        $n = 0
        while ($true) {
            $choice = Read-JlValue ("{0} (1-{1}, or o)" -f $Prompt, $files.Count) '1'
            if ($choice -match '^[Oo]$') { break }
            if ([int]::TryParse($choice, [ref] $n) -and $n -ge 1 -and $n -le $files.Count) { break }
            Write-JlWarn "Invalid choice: '$choice' (must be 1-$($files.Count) or 'o'). Try again."
        }
    }

    if ($choice -match '^[Oo]$') {
        $picked = Read-JlValue $Prompt $DefaultPath
    } else {
        $picked = $files[$n - 1].FullName
        Write-JlSuccess "Selected: $picked"
    }

    if (-not (Test-Path -LiteralPath $picked -PathType Leaf)) {
        Stop-JlWithError "Input file not found: $picked"
    }
    return $picked
}

# ============================================================================
# config.env (bash KEY="value" format, shared with lib.sh)
# ============================================================================
# Parses config.env into a hashtable. Understands KEY=value and KEY="value",
# skips blanks and # comments, and strips a trailing inline comment only when
# the value was quoted (an unquoted # is part of the value in bash too).
function Read-JlConfigFile {
    param([Parameter(Mandatory = $true)][string] $Path)

    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }

    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0)     { continue }
        if ($trimmed.StartsWith('#'))  { continue }
        if ($trimmed.StartsWith('export ')) { $trimmed = $trimmed.Substring(7).Trim() }

        $eq = $trimmed.IndexOf('=')
        if ($eq -lt 1) { continue }

        $key = $trimmed.Substring(0, $eq).Trim()
        $val = $trimmed.Substring($eq + 1).Trim()

        if ($val.Length -ge 2 -and $val.StartsWith('"') -and $val.EndsWith('"')) {
            $val = $val.Substring(1, $val.Length - 2)
            # bash unescapes \" and \\ inside double quotes.
            $val = $val.Replace('\"', '"').Replace('\\', '\')
        } elseif ($val.Length -ge 2 -and $val.StartsWith("'") -and $val.EndsWith("'")) {
            $val = $val.Substring(1, $val.Length - 2)
        }

        # Later assignments win, matching a re-sourced bash file.
        $map[$key] = $val
    }
    return $map
}

# Appends KEY="value" to config.env, in the same format lib.sh writes and reads.
# Appending rather than rewriting matches lib.sh, where later lines override.
function Set-JlConfigValue {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $Value
    )
    if ([string]::IsNullOrEmpty($script:JL_CONFIG)) {
        Stop-JlWithError "Set-JlConfigValue called before a collaboration was activated."
    }
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
    $line = '{0}="{1}"' -f $Name, $escaped
    # LF, no BOM: the same file is read by lib.sh when both sides share a host.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($script:JL_CONFIG, $line + "`n", $utf8NoBom)
}

# ============================================================================
# Per-collaboration state
# ============================================================================
function Get-JlLocalCollabs {
    if (-not (Test-Path -LiteralPath $script:JL_COLLABS_DIR)) { return @() }
    return @(Get-ChildItem -LiteralPath $script:JL_COLLABS_DIR -Directory |
             Sort-Object LastWriteTime -Descending)
}

# The joint key id to use when none was explicitly chosen: CURRENT if it still
# exists on disk, otherwise the most recently touched collab.
# A file counts as present only when it exists and is not empty: a step that failed part-way
# can leave an empty file behind, and reusing it would publish an empty key. Twin of bash -s.
function Test-JlFileReady {
    param([Parameter(Mandatory = $true)][string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    return ((Get-Item -LiteralPath $Path).Length -gt 0)
}

function Get-JlActiveJointKey {
    if (Test-Path -LiteralPath $script:JL_CURRENT_FILE) {
        $current = ([System.IO.File]::ReadAllText($script:JL_CURRENT_FILE)).Trim()
        if ($current -and (Test-Path -LiteralPath (Join-Path $script:JL_COLLABS_DIR $current))) {
            return $current
        }
    }
    # @(...) around the call: a function returning an empty array unrolls to
    # $null at the call site, and $null.Count throws under Set-StrictMode.
    $collabs = @(Get-JlLocalCollabs)
    if ($collabs.Count -gt 0) { return $collabs[0].Name }
    return ''
}

# Points the per-collab path variables at one joint key, and records it as
# CURRENT so a later bare script run resolves to the same collaboration.
function Set-JlActiveJointKey {
    param([Parameter(Mandatory = $true)][string] $JointKeyId)

    $script:JL_WORKDIR  = Join-Path $script:JL_COLLABS_DIR $JointKeyId
    $script:JL_CONFIG   = Join-Path $script:JL_WORKDIR 'config.env'
    $script:JL_KEYS_DIR = Join-Path $script:JL_WORKDIR 'keys'
    $script:JL_ENV_DIR  = Join-Path $script:JL_WORKDIR 'envelopes'
    $script:JL_PEER_DIR = Join-Path $script:JL_WORKDIR 'peer'

    foreach ($d in @($script:JL_WORKDIR, $script:JL_KEYS_DIR, $script:JL_ENV_DIR, $script:JL_PEER_DIR)) {
        if (-not (Test-Path -LiteralPath $d)) {
            New-Item -ItemType Directory -Force -Path $d | Out-Null
        }
    }

    if (-not (Test-Path -LiteralPath $script:JL_ROOT)) {
        New-Item -ItemType Directory -Force -Path $script:JL_ROOT | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($script:JL_CURRENT_FILE, $JointKeyId + "`n", $utf8NoBom)
}

# Loads config.env for the active collaboration into the session variables.
function Import-JlSession {
    if ([string]::IsNullOrEmpty($script:JL_CONFIG)) {
        $jk = Get-JlActiveJointKey
        if ([string]::IsNullOrEmpty($jk)) {
            Stop-JlWithError "No active collab found under $($script:JL_COLLABS_DIR). Run 00-init.ps1 first."
        }
        Set-JlActiveJointKey $jk
    }
    if (-not (Test-Path -LiteralPath $script:JL_CONFIG)) {
        Stop-JlWithError "No session config at $($script:JL_CONFIG). Run 00-init.ps1 first."
    }

    $cfg = Read-JlConfigFile $script:JL_CONFIG

    foreach ($required in @('JULENNY_API_KEY', 'JULENNY_API_BASE', 'JULENNY_PROJECT_ID',
                            'JULENNY_PERMISSION_ID', 'JULENNY_SIGNING_SECRET')) {
        if (-not $cfg.ContainsKey($required) -or [string]::IsNullOrWhiteSpace($cfg[$required])) {
            Stop-JlWithError "config.env missing $required"
        }
    }

    $script:JULENNY_API_KEY        = $cfg['JULENNY_API_KEY']
    $script:JULENNY_API_BASE       = $cfg['JULENNY_API_BASE']
    $script:JULENNY_PROJECT_ID     = $cfg['JULENNY_PROJECT_ID']
    $script:JULENNY_PERMISSION_ID  = $cfg['JULENNY_PERMISSION_ID']
    $script:JULENNY_SIGNING_SECRET = $cfg['JULENNY_SIGNING_SECRET']

    # Anything else in config.env (JULENNY_INPUT_CSV, function slug, ...) is
    # exposed under the same name so phase scripts can read it.
    foreach ($k in $cfg.Keys) {
        Set-Variable -Name $k -Value $cfg[$k] -Scope Script -Force
    }

    # config.env records the DATA role the platform reported for this permission, which
    # 00-init resolved. It wins over the side we were started as: a permission created
    # in the other direction inside this collaboration legitimately runs the other way
    # round, and the profile has to follow it or the peer label, the permission view and
    # the function-input role all describe the wrong party.
    if ($script:JULENNY_OUR_SIDE -and ($script:JULENNY_OUR_SIDE -ne $script:JL_PROFILE_SIDE)) {
        $env:JULENNY_OUR_SIDE = $script:JULENNY_OUR_SIDE
        Import-JlSideProfile $script:JULENNY_OUR_SIDE
    }

    # The FHE secret share is named after the KEYSETUP role, not the data role.
    #
    # The side profile sets a default filename, but it is a DATA-role profile and the two
    # roles can disagree: a permission can be created in either direction inside one
    # collaboration, so the data owner is not always the keysetup lead. Taking the name from
    # the side profile makes a reversed permission look for the wrong file - and a missing
    # file is the LUCKY outcome, because with both names present it would partial-decrypt
    # with the wrong role and return a silently wrong answer.
    #
    # When config.env carries no role the side profile's default stands, which is the old
    # behaviour and is correct wherever the two roles agree.
    if ($script:JULENNY_ROLE) {
        $shareForRole = Get-JlSecretShareFileForRole $script:JULENNY_ROLE
        if ($shareForRole) { $script:JL_SECRET_SHARE_FILE = $shareForRole }
    }
}

# ============================================================================
# Platform API
# ============================================================================
# Returns the parsed JSON body. Throws on transport failure; a non-2xx response
# surfaces as a terminating error carrying the platform's message.
function Invoke-JlApi {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('GET', 'POST', 'PATCH', 'PUT', 'DELETE')]
        [string] $Method,
        [Parameter(Mandatory = $true)][string] $Path,
        $Body = $null,
        [switch] $AllowFailure
    )
    $uri = $script:JULENNY_API_BASE + $Path
    $headers = @{ 'x-api-key' = $script:JULENNY_API_KEY }

    $params = @{
        Method      = $Method
        Uri         = $uri
        Headers     = $headers
        ErrorAction = 'Stop'
    }
    if ($null -ne $Body) {
        $params['Body']        = (ConvertTo-Json $Body -Depth 20 -Compress)
        $params['ContentType'] = 'application/json'
    }

    try {
        $script:JL_LAST_API_ERROR = ''
        $script:JL_LAST_API_STATUS = 0
        return Invoke-RestMethod @params
    } catch {
        # The platform explains every refusal in the response body - "Partner company not
        # found.", "No remaining executions.", and so on. Losing it leaves the operator
        # with a bare status code and nothing to act on, which is what happened to a
        # mistyped collaboration id: a 400 and no hint that the id was the problem.
        #
        # Read the body BOTH ways. PowerShell puts it in ErrorDetails.Message sometimes and
        # leaves it on the response stream other times, depending on the content type and
        # how the request failed, and neither is reliable on its own.
        $status = ''
        $raw    = ''
        try { if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $raw = "$($_.ErrorDetails.Message)" } } catch { }
        try {
            $resp = $_.Exception.Response
            if ($resp) {
                try { $status = [int] $resp.StatusCode } catch { }
                if (-not $raw) {
                    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    $raw = $reader.ReadToEnd()
                }
            }
        } catch { }

        # Prefer the platform's own sentence over the JSON wrapper around it.
        $friendly = ''
        if ($raw) {
            try {
                $parsed = $raw | ConvertFrom-Json
                if ($parsed -and (Test-JlHasProperty $parsed 'error')) { $friendly = "$($parsed.error)" }
            } catch { $friendly = $raw }
        }
        if (-not $friendly) { $friendly = $_.Exception.Message }

        $script:JL_LAST_API_ERROR = $friendly
        # With -AllowFailure the caller gets $null either way; the status tells a refusal
        # the platform explained (4xx) from a platform that could not be reached (0).
        $script:JL_LAST_API_STATUS = if ($status) { [int] $status } else { 0 }
        if ($AllowFailure) { return $null }

        # A refused key gets the same explanation as in lib.sh: on its own, "failed (401)"
        # does not say that the key is the problem, or that a key from another platform
        # fails exactly this way.
        if ($status -eq 401) {
            Stop-JlWithError ("The platform rejected this API key (401) at $($script:JULENNY_API_BASE).`n" +
                "     The key is wrong, inactive, or belongs to a different environment.`n" +
                "     A dev key used against prod fails exactly this way.")
        }
        $prefix = if ($status) { "$Method $Path failed ($status)" } else { "$Method $Path failed" }
        Stop-JlWithError "$prefix`: $friendly"
    }
}

# Downloads to a file. Uses Invoke-WebRequest -OutFile, NOT Invoke-RestMethod:
# the latter parses the body, which corrupts ciphertext and key material.
function Save-JlApiFile {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $OutFile,
        [string] $Method = 'GET'
    )
    $uri = $script:JULENNY_API_BASE + $Path
    $headers = @{ 'x-api-key' = $script:JULENNY_API_KEY }

    $parent = Split-Path -Parent $OutFile
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    try {
        Invoke-WebRequest -Method $Method -Uri $uri -Headers $headers `
                          -OutFile $OutFile -UseBasicParsing -ErrorAction Stop | Out-Null
    } catch {
        Stop-JlWithError "download $Path failed: $($_.Exception.Message)"
    }
    if (-not (Test-Path -LiteralPath $OutFile)) {
        Stop-JlWithError "download $Path produced no file at $OutFile"
    }
}

# ============================================================================
# Permission / keysetup queries
# ============================================================================
function Get-JlKeysetupState {
    return Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup"
}

# This machine's own key-setup rounds already on the platform. The contributions are keyed
# by collaboration: the lead's is named, and "main" is the other one. Twin of lib.sh.
function Get-JlMyPublishedRounds {
    $ks = Get-JlKeysetupState
    if (-not $ks -or -not (Test-JlHasProperty $ks 'contributions') -or -not $ks.contributions) { return @() }
    $lead = [string] $ks.keysetupLeadCollaborationId
    $names = @($ks.contributions.PSObject.Properties | ForEach-Object { $_.Name })
    $me = ''
    if ($ks.yourKeysetupRole -eq 'lead') { $me = $lead }
    else { $me = @($names | Where-Object { $_ -ne $lead })[0] }
    if (-not $me -or -not ($names -contains $me)) { return @() }
    return @($ks.contributions.$me | ForEach-Object { [int] $_ })
}

function Test-JlRoundPublished {
    param([Parameter(Mandatory = $true)][int] $Round)
    return ((Get-JlMyPublishedRounds) -contains $Round)
}

# True, and says so, when this machine already published -Round and still holds the file it
# was made from. A re-run after a crash must KEEP such a round, not make it again: the relin
# and sum rounds carry fresh randomness, the other side may already have built on the
# published one, and later steps combine from the local file.
function Test-JlRoundKept {
    param([Parameter(Mandatory = $true)][int] $Round, [Parameter(Mandatory = $true)][string] $MessageType,
          [Parameter(Mandatory = $true)][string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    if (-not (Test-JlRoundPublished -Round $Round)) { return $false }
    Write-JlInfo "Round $Round ($MessageType) is already on the platform; keeping it."
    return $true
}

# Fetches the permission out of the active-permissions LIST, filtered to our
# side's view, rather than by id. That is what lib.sh does, and the list
# endpoint is the one that self-heals a permission whose derived fields drifted.
# Every permission this account holds, whichever direction it runs.
#
# The platform's list endpoint is one-sided: view=granted returns the permissions where
# this company is the data owner, view=received the ones where it is the consumer. A
# collaboration can hold both, so anything that asks "what is in this collaboration"
# has to ask twice. Asking once is what made a permission created in the other
# direction invisible - it could be created and then never selected again.
#
# Deduped by id: the two views are disjoint today, but a permission appearing in both
# would otherwise be listed twice.
function Get-JlAllMyPermissions {
    $all = @()
    foreach ($view in @('granted', 'received')) {
        $resp = Invoke-JlApi GET "/api/fhe-permissions?status=active&view=$view" -AllowFailure
        if ($resp -and ((Test-JlHasProperty $resp 'permissions'))) { $all += @($resp.permissions) }
    }
    $seen = @{}
    $out = @()
    foreach ($p in $all) {
        if (-not $seen.ContainsKey("$($p.id)")) {
            $seen["$($p.id)"] = $true
            $out += $p
        }
    }
    return $out
}

# A large-dataset permission's size in the words the pickers use ("up to 16K records", plus
# ", not confirmed yet" while it is only proposed), or '' for every other function. Never
# fails: a header line is not worth stopping a run for. Twin of permission_size_text in lib.sh.
function Get-JlPermissionSizeText {
    param([string] $PermissionId = '')
    if (-not $PermissionId) { $PermissionId = $script:JULENNY_PERMISSION_ID }
    if (-not $PermissionId) { return '' }
    try {
        $p = @(Get-JlAllMyPermissions | Where-Object { $_.id -eq $PermissionId }) | Select-Object -First 1
    } catch { return '' }
    if (-not $p -or -not (Test-JlHasProperty $p 'datasetSize') -or -not $p.datasetSize) { return '' }
    $text = "up to $($p.datasetSize.size) records"
    if ($p.datasetSize.status -ne 'confirmed') { $text += ', not confirmed yet' }
    return $text
}

function Get-JlPermission {
    param(
        [string] $PermissionId = ''
    )
    if (-not $PermissionId) { $PermissionId = $script:JULENNY_PERMISSION_ID }

    # Both views: a permission running in the other direction is still ours to read,
    # and which view holds it is exactly what the caller should not have to know.
    $match = @(Get-JlAllMyPermissions | Where-Object { $_.id -eq $PermissionId })
    if ($match.Count -gt 0) { return $match[0] }
    Stop-JlWithError "Permission $PermissionId is not among this account's active permissions."
}

# "dataConsumer" (default) or "dataOwner": which side decrypts the plaintext.
# Mode "both" exists in the platform plan but is deferred (needs transport-key
# infrastructure for blind relay between parties).
function Get-JlResultVisibility {
    $perm = Get-JlPermission
    $vis = ''
    if ($perm -and (Test-JlHasProperty $perm 'resultVisibility')) {
        $vis = $perm.resultVisibility
    }
    if ([string]::IsNullOrWhiteSpace($vis)) { $vis = 'dataConsumer' }
    return $vis
}

# A or B: the side whose table an itemized large-dataset result comes back in, which is the
# side that sees the result. The function's first record input is side A, the second side B.
# Settled by the permission, so the scripts work it out and never ask. Twin of
# viewer_party_tag in lib.sh.
function Get-JlViewerPartyTag {
    $vis = Get-JlResultVisibility
    $role = 'queryAnalyst'
    if ($vis -eq 'dataOwner') { $role = 'dataOwner' }
    $def = Get-Content -LiteralPath (Join-Path $script:JL_WORKDIR 'function-def.json') -Raw | ConvertFrom-Json
    $records = @($def.inputs | Where-Object { $_.schema -eq 'signature-table' })
    for ($i = 0; $i -lt $records.Count -and $i -lt 2; $i++) {
        if ($records[$i].role -eq $role) {
            if ($i -eq 0) { return 'A' }
            return 'B'
        }
    }
    Stop-JlWithError "Cannot tell which side sees the result of this permission."
}

# The cycle marker: which execution THIS permission is currently waiting on.
#
# Keyed by permission, because JL_WORKDIR is the COLLABORATION directory and a
# collaboration holds many permissions. With a single shared marker a brand-new
# permission would read the previous permission's execution id: a fresh permission with
# no executions at all would wait for one belonging to another and fetch its result. As
# the releaser it would be stopped only by a 403 on the partial; as the viewer it would
# combine it and print the previous permission's answer as this cycle's result. Twin of
# jl_exec_marker.
function Get-JlExecMarkerPath {
    return (Join-Path $script:JL_WORKDIR "last_exec_id.$($script:JULENNY_PERMISSION_ID)")
}

# "dataOwner" -> "data owner", for anything shown to a human.
#
# Reads the property defensively: under Set-StrictMode 2.0, touching a property the API
# did not send is a terminating error, and both fields are optional on older records.
function Get-JlSideLabel {
    param($Obj, [string] $Property)
    if ($null -eq $Obj) { return '?' }
    if (-not (Test-JlHasProperty $Obj $Property)) { return '?' }
    switch ($Obj.$Property) {
        'dataOwner'    { return 'data owner' }
        'dataConsumer' { return 'data consumer' }
        default        { return '?' }
    }
}

# The viewer downloads the encrypted result plus the peer's partial and runs the
# final combine. The releaser produces a partial and never sees plaintext.
function Test-JlAmViewer {
    $vis = Get-JlResultVisibility
    if ($script:JULENNY_OUR_SIDE -eq 'data-consumer') { return ($vis -eq 'dataConsumer') }
    return ($vis -eq 'dataOwner')
}

function Test-JlAmReleaser {
    return (-not (Test-JlAmViewer))
}

function Get-JlPeerMessages {
    return Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/messages" -AllowFailure
}

# ============================================================================
# Collaboration / permission / function listing
# ============================================================================
function Get-JlCollaborations {
    $resp = Invoke-JlApi GET "/api/fhe-projects?view=$($script:JL_PERM_VIEW)"
    if ($null -eq $resp) { return @() }
    if ((Test-JlHasProperty $resp 'projects')) { return @($resp.projects) }
    return @($resp)
}

# Every permission under one joint key, in BOTH directions.
#
# This is what the permission picker lists, so listing one view meant a permission
# created in the other direction could never be picked - which is the whole of the
# reversed-permission case.
function Get-JlPermissionsForJointKey {
    param([Parameter(Mandatory = $true)][string] $JointKeyId)
    return @(Get-JlAllMyPermissions | Where-Object { $_.jointKeyId -eq $JointKeyId })
}

function Get-JlFunctions {
    $resp = Invoke-JlApi GET "/api/functions"
    if ($null -eq $resp) { return @() }
    if ((Test-JlHasProperty $resp 'functions')) { return @($resp.functions) }
    return @($resp)
}

function Get-JlFunctionsByScheme {
    param([Parameter(Mandatory = $true)][ValidateSet('CKKS', 'BFV')][string] $Scheme)
    return @(Get-JlFunctions | Where-Object { $_.scheme -eq $Scheme })
}

# Datasets for ONE function input, not every dataset in the company.
#
# Without the narrowing the prompt for one input listed every dataset ever uploaded, because
# nothing recorded what a dataset was for. Uploads now carry the input name; the platform
# filters on it and keeps untagged older datasets, judging those on kind alone.
function Get-JlMyDatasetsInProject {
    param([string] $InputName = '', [string] $Kind = '')
    $qs = "?projectId=$($script:JULENNY_PROJECT_ID)"
    if ($InputName) { $qs += "&inputName=$InputName" }
    if ($Kind)      { $qs += "&kind=$Kind" }
    $resp = Invoke-JlApi GET "/api/fhe-datasets$qs" -AllowFailure
    if ($null -eq $resp) { return @() }
    if ((Test-JlHasProperty $resp 'datasets')) { return @($resp.datasets) }
    return @($resp)
}

# ============================================================================
# The offline CLI
# ============================================================================
# Every crypto operation shells out to julenny-toolkit. PowerShell does not fail
# on a native non-zero exit, so $LASTEXITCODE must be checked every time or a
# failed encrypt looks like a success and the wrong bytes get uploaded.
# Runs the CLI with 'Continue' in force: under the library-wide 'Stop', Windows PowerShell turns
# the CLI's first stderr line into a terminating NativeCommandError, so the run would end on a raw
# PowerShell trace before the exit code below is ever checked. Output comes back as plain lines.
function Invoke-JlNativeCli {
    param([Parameter(Mandatory = $true)][string[]] $CliArgs)
    $exe = 'julenny-toolkit'
    if ($env:JULENNY_TOOLKIT_BIN) { $exe = $env:JULENNY_TOOLKIT_BIN }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $exe @CliArgs 2>&1 | ForEach-Object { "$_" })
    } finally {
        $ErrorActionPreference = $prev
    }
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Lines = $lines }
}

function Invoke-JlCli {
    param(
        [Parameter(Mandatory = $true)][string[]] $CliArgs,
        [switch] $PassThru
    )
    $r = Invoke-JlNativeCli $CliArgs
    $output = $r.Lines
    if ($r.ExitCode -ne 0) {
        Stop-JlWithError ("julenny-toolkit {0} failed (exit {1}):`n{2}" -f ($CliArgs -join ' '), $r.ExitCode, ($output -join "`n"))
    }
    if ($PassThru) { return ($output -join "`n") }
}

# Same, but returns $false instead of exiting. Used where one failure should
# skip an item and carry on rather than end the run.
function Invoke-JlCliAllowFail {
    param([Parameter(Mandatory = $true)][string[]] $CliArgs)
    $r = Invoke-JlNativeCli $CliArgs
    $output = $r.Lines
    if ($r.ExitCode -ne 0) {
        Write-JlWarn ("julenny-toolkit {0} failed (exit {1}):" -f ($CliArgs -join ' '), $r.ExitCode)
        $output | ForEach-Object { Write-Host "    $_" }
        return $false
    }
    return $true
}

# Ed25519 signature as lowercase hex, the form the platform's x-jl-signature
# header expects (the bash side does this with xxd -p).
function Get-JlFileHex {
    param([Parameter(Mandatory = $true)][string] $Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLower()
}

# ============================================================================
# Peer key-share transfer
# ============================================================================
# The platform resolves "peer" from the grant plus our auth; no peer id needed.
function Get-JlPeerKeysetupMessages {
    return Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup/messages?from=peer" -AllowFailure
}

function Get-JlPeerMessageOfType {
    param([Parameter(Mandatory = $true)][string] $MessageType)
    $resp = Get-JlPeerKeysetupMessages
    if ($null -eq $resp) { return $null }
    if (-not ((Test-JlHasProperty $resp 'messages'))) { return $null }
    foreach ($m in @($resp.messages)) {
        if ($m.messageType -eq $MessageType) { return $m }
    }
    return $null
}

# Fetches the peer's share, whether it came inline or via object storage, and
# writes the raw bytes to disk.
function Save-JlPeerShare {
    param(
        [Parameter(Mandatory = $true)][string] $MessageType,
        [Parameter(Mandatory = $true)][string] $OutPath
    )
    $msg = Get-JlPeerMessageOfType $MessageType
    if ($null -eq $msg) {
        Stop-JlWithError "$($script:JL_PEER_LABEL) has not yet submitted a '$MessageType' share. Tell them to run the previous step."
    }

    $payloadB64 = ''
    if ((Test-JlHasProperty $msg 'payloadB64')) { $payloadB64 = $msg.payloadB64 }
    $downloadUrl = ''
    if ((Test-JlHasProperty $msg 'downloadUrl')) { $downloadUrl = $msg.downloadUrl }

    $parent = Split-Path -Parent $OutPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    if (-not [string]::IsNullOrWhiteSpace($payloadB64)) {
        [System.IO.File]::WriteAllBytes($OutPath, [Convert]::FromBase64String($payloadB64))
        Write-JlSuccess "Downloaded peer's $MessageType -> $OutPath (inline)"
    } elseif (-not [string]::IsNullOrWhiteSpace($downloadUrl)) {
        Write-JlInfo "Downloading peer's $MessageType from object storage..."
        try {
            # No api key header: this is a pre-signed object storage URL.
            Invoke-WebRequest -Uri $downloadUrl -OutFile $OutPath -UseBasicParsing -ErrorAction Stop | Out-Null
        } catch {
            Stop-JlWithError "object storage download failed for ${MessageType}: $($_.Exception.Message)"
        }
        $len = (Get-Item -LiteralPath $OutPath).Length
        if ($len -le 0) { Stop-JlWithError "Downloaded file is empty" }
        Write-JlSuccess "Downloaded peer's $MessageType -> $OutPath ($len bytes, via object storage)"
    } else {
        Stop-JlWithError "Peer's '$MessageType' message has neither payloadB64 nor downloadUrl."
    }
}

# Ask which columns of a CSV should be matched on.
#
# Each party chooses independently: the two files may hold the same fields in DIFFERENT
# positions, and an id can be column 1 here and column 3 there and still match. What the two
# sides must agree on is the ORDER of the chosen fields when more than one is picked, because
# they are joined in that order before hashing.
#
# Only meaningful for hash-based matching (indicator-hash). Returns '' for "use the default",
# which leaves the function-def's own setting alone.
function Read-JlColumnChoice {
    param([Parameter(Mandatory = $true)][string] $InputName,
          [Parameter(Mandatory = $true)][string] $FilePath)

    Write-Host ""
    Write-Host "  Which columns of this file should be matched on?"
    Write-Host "    ENTER     all columns (default)"
    Write-Host "    1         just column 1"
    Write-Host "    1,3       columns 1 and 3, in that order"
    Write-Host "  Columns are numbered from 1. The other party picks their own columns, so the"
    Write-Host "  same field may sit in a different position on their side. If you pick more than"
    Write-Host "  one, both sides must list the SAME FIELDS IN THE SAME ORDER or nothing will match."
    $ans = (Read-JlValue "  Columns for '$InputName'" 'all').Trim()
    if ($ans -eq '' -or $ans -eq 'all') { return '' }
    if ($ans -notmatch '^[0-9]+(\s*,\s*[0-9]+)*$') {
        Write-JlWarn "  '$ans' is not a column list. Using all columns."
        return ''
    }
    return ($ans -replace '\s', '')
}

# Polls until the peer submits the named share. Same output as lib.sh so the
# two sides produce comparable logs.
function Wait-JlPeerShare {
    param(
        [Parameter(Mandatory = $true)][string] $MessageType
    )
    Start-JlWait "Waiting for $($script:JL_PEER_LABEL) to submit '$MessageType'..."
    while ($true) {
        if ($null -ne (Get-JlPeerMessageOfType $MessageType)) {
            Complete-JlWait
            Write-JlSuccess "$($script:JL_PEER_LABEL) submitted '$MessageType'."
            return
        }
        Write-JlWaitDot
        Start-Sleep -Seconds 15
    }
}

# ============================================================================
# Envelope signing and upload
# ============================================================================
if (-not (Get-Variable -Name JL_INLINE_THRESHOLD_BYTES -Scope Script -ErrorAction SilentlyContinue)) {
    if ($env:JL_INLINE_THRESHOLD_BYTES) {
        $script:JL_INLINE_THRESHOLD_BYTES = [int64] $env:JL_INLINE_THRESHOLD_BYTES
    } else {
        $script:JL_INLINE_THRESHOLD_BYTES = 15MB
    }
}

# The platform signs the URL with an x-goog-content-length-range of exactly
# DeclaredBytes, and the PUT has to send the same header or object storage
# refuses it. So the size goes with the request, and the PUT derives the header
# from the same file (lib.sh does the same).
function Request-JlUploadUrl {
    param(
        [Parameter(Mandatory = $true)][int]   $Round,
        [Parameter(Mandatory = $true)][int64] $DeclaredBytes
    )
    $resp = Invoke-JlApi POST "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup/messages/upload-url" `
                         -Body @{ round = $Round; declaredBytes = $DeclaredBytes }
    $url = ''
    $key = ''
    if ($resp) {
        if ((Test-JlHasProperty $resp 'uploadUrl')) { $url = $resp.uploadUrl }
        if ((Test-JlHasProperty $resp 'objectKey')) { $key = $resp.objectKey }
    }
    if ([string]::IsNullOrWhiteSpace($url) -or [string]::IsNullOrWhiteSpace($key)) {
        Stop-JlWithError "Failed to obtain upload URL for round $Round."
    }
    return @{ UploadUrl = $url; ObjectKey = $key }
}

# Signs a payload into an envelope and posts it. Small payloads are embedded in
# the envelope; large ones go to object storage first and the envelope carries a
# reference. The size split matches lib.sh so both sides behave identically.
function Publish-JlEnvelope {
    param(
        [Parameter(Mandatory = $true)][string] $BinPath,
        [Parameter(Mandatory = $true)][int]    $Round,
        [Parameter(Mandatory = $true)][string] $MessageType
    )
    $jsonPath  = Join-Path $script:JL_ENV_DIR "$MessageType.json"
    $sizeBytes = (Get-Item -LiteralPath $BinPath).Length

    if ($sizeBytes -lt $script:JL_INLINE_THRESHOLD_BYTES) {
        Write-JlInfo "Wrapping $MessageType (round $Round, inline, $sizeBytes bytes)"
        Invoke-JlCli @(
            'crypto', 'wrap-envelope',
            '--payload',       $BinPath,
            '--secret-key',    $script:JULENNY_SIGNING_SECRET,
            '--output',        $jsonPath,
            '--permission-id', $script:JULENNY_PERMISSION_ID,
            '--round',         "$Round",
            '--message-type',  $MessageType
        )
    } else {
        Write-JlInfo "Wrapping $MessageType (round $Round, object storage-mediated, $sizeBytes bytes)"
        $target = Request-JlUploadUrl -Round $Round -DeclaredBytes $sizeBytes

        Write-JlInfo "  Uploading payload to object storage ($($target.ObjectKey))..."
        try {
            # -InFile streams the raw bytes. Passing -Body with file contents
            # would re-encode them and corrupt the payload.
            Invoke-WebRequest -Method PUT -Uri $target.UploadUrl `
                              -InFile $BinPath -ContentType 'application/octet-stream' `
                              -Headers @{ 'x-goog-content-length-range' = "0,$sizeBytes" } `
                              -UseBasicParsing -ErrorAction Stop | Out-Null
        } catch {
            Stop-JlWithError "object storage PUT failed: $($_.Exception.Message) (a 403 here means the $sizeBytes-byte size bound the URL was signed with does not match what was sent)"
        }
        Write-JlSuccess "  Uploaded to object storage"

        # Sign a digest of the payload alongside the reference. The platform keeps it and
        # serves it in the key manifest, which is how a client later tells a stale local
        # key from a current one - the check that was missing when both sides spent days
        # computing with rotation keys built from an outdated index set.
        $payloadSha = Get-JlSha256 $BinPath

        Invoke-JlCli @(
            'crypto', 'wrap-envelope',
            '--object-key',    $target.ObjectKey,
            '--size-bytes',    "$sizeBytes",
            '--sha256',        $payloadSha,
            '--secret-key',    $script:JULENNY_SIGNING_SECRET,
            '--output',        $jsonPath,
            '--permission-id', $script:JULENNY_PERMISSION_ID,
            '--round',         "$Round",
            '--message-type',  $MessageType
        )
    }

    Write-JlInfo "Posting envelope to /keysetup/messages..."
    $uri = $script:JULENNY_API_BASE + "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup/messages"
    try {
        # -InFile posts the signed envelope exactly as the CLI wrote it. Parsing
        # and re-serializing could reorder keys and invalidate the signature.
        $resp = Invoke-RestMethod -Method POST -Uri $uri `
                                  -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY } `
                                  -InFile $jsonPath -ContentType 'application/json' -ErrorAction Stop
        if ($resp -and ((Test-JlHasProperty $resp 'message'))) {
            Write-JlSuccess "Uploaded ${MessageType}: $($resp.message)"
        } else {
            Write-JlSuccess "Uploaded $MessageType"
        }
    } catch {
        # A keysetup that is already complete is not an error: the peer may have
        # finalized between our check and this post. Same tolerance as lib.sh.
        $body = ''
        try {
            $r = $_.Exception.Response
            if ($r) { $body = (New-Object System.IO.StreamReader($r.GetResponseStream())).ReadToEnd() }
        } catch { }
        if ($body -match 'in state .?complete|already complete|cannot accept messages') {
            Write-JlInfo "$MessageType not needed: keysetup already complete."
        } else {
            Stop-JlWithError "Upload of $MessageType failed: $($_.Exception.Message) $body"
        }
    }
}

# Writes the permission's function definition to the workdir and returns it.
function Update-JlFunctionDef {
    $perm = Get-JlPermission
    # The API calls this field `fheFunction`. This read `functionSlug`, which does not
    # exist on that object, so under Set-StrictMode 2.0 the access threw, the caller's
    # try/catch swallowed it, and every Windows run printed "Could not refresh the
    # function definition; using the local copy" and carried on with a cached file. Not
    # an offline fallback: the refresh had never once succeeded on this side. The bash
    # twin reads the right field, which is why only Windows was affected.
    $slug = ''
    if (Test-JlHasProperty $perm 'fheFunction')  { $slug = "$($perm.fheFunction)" }
    if (-not $slug -and (Test-JlHasProperty $perm 'functionSlug')) { $slug = "$($perm.functionSlug)" }
    $version = ''
    if (Test-JlHasProperty $perm 'functionVersion') { $version = "$($perm.functionVersion)" }
    if ([string]::IsNullOrWhiteSpace($slug)) {
        Stop-JlWithError "Permission $($script:JULENNY_PERMISSION_ID) reports no function slug (looked for fheFunction and functionSlug)."
    }
    if ([string]::IsNullOrWhiteSpace($version)) {
        Stop-JlWithError "Permission $($script:JULENNY_PERMISSION_ID) reports no functionVersion; cannot fetch a version-exact definition."
    }
    # /api/functions/<slug>/<version>/definition is the route the platform serves, and
    # the same one the bash library and the grant-creation path below already use.
    $def = Invoke-JlApi GET "/api/functions/$slug/$version/definition"
    if (-not (Test-JlHasProperty $def 'slug') -or -not (Test-JlHasProperty $def 'inputs')) {
        Stop-JlWithError "Platform response for $slug v$version does not look like a function definition."
    }
    $out = Join-Path $script:JL_WORKDIR 'function-def.json'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($out, (ConvertTo-Json $def -Depth 30), $utf8NoBom)
    return $def
}

# ============================================================================
# Creating collaborations and permissions
# ============================================================================
function New-JlCollaboration {
    param(
        [Parameter(Mandatory = $true)][string] $PartnerCollaborationId,
        [Parameter(Mandatory = $true)][string] $Name,
        [string] $Description = 'Created from the JuLenny scripts.'
    )
    # -AllowFailure, so a refusal comes back as empty with the reason in
    # $script:JL_LAST_API_ERROR rather than ending the run. The commonest refusal here is
    # a collaboration id that does not exist on THIS platform - ids are per-platform, so a
    # prod id pasted into a dev run looks exactly like a typo - and the right response to
    # that is to ask again, not to make the operator start from the beginning.
    $resp = Invoke-JlApi POST "/api/fhe-projects" -AllowFailure -Body @{
        partnerCompanyId = $PartnerCollaborationId
        name             = $Name
        description      = $Description
    }
    if (-not $resp) {
        $why = if ($script:JL_LAST_API_ERROR) { $script:JL_LAST_API_ERROR } else { 'the platform refused the request.' }
        Write-JlWarn "Could not create the collaboration: $why"
        return ''
    }
    $newId = ''
    if ((Test-JlHasProperty $resp 'project') -and $resp.project) { $newId = $resp.project.id }
    elseif ((Test-JlHasProperty $resp 'id'))                     { $newId = $resp.id }
    if ([string]::IsNullOrWhiteSpace($newId)) {
        Write-JlWarn "The platform accepted the collaboration but returned no id."
        return ''
    }
    return $newId
}

# resultVisibility is "dataConsumer" (default) or "dataOwner". Mode "both" is
# deferred (needs transport-key infrastructure).
# Ask for an optional expiry, mirroring lead/00-init.sh:191. PowerShell never asked, so every
# permission created from Windows was open-ended while the bash side offered the choice - the
# two halves of the same wizard behaving differently. Blank means no expiry, which stays the
# default because an expiry CANNOT be extended later: a short one silently strands the
# collaboration and the only remedy is a new grant plus a new keysetup ceremony.
function Read-JlExpirationDate {
    $days = Read-JlValue "Permission expiration in days from now (blank = no expiry)" ''
    if (-not $days) {
        Write-JlInfo "Permission will not expire (no expiration date set)."
        return ''
    }
    $n = 0
    if (-not [int]::TryParse($days, [ref] $n) -or $n -le 0) {
        Stop-JlWithError "Expiration days must be a positive integer or blank (got: '$days')."
    }
    $iso = (Get-Date).ToUniversalTime().AddDays($n).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    Write-JlInfo "Permission will expire: $iso"
    return $iso
}

# The dataset sizes a large-dataset permission can be made for, smallest first. The same ids
# as the toolkit's own table (core/src/psi/size_class.cpp) and the platform's; the platform
# refuses any other, so a drift here fails loudly.
$script:JL_PSI_SIZE_CLASSES = @('1K', '2K', '4K', '8K', '16K', '32K', '64K')

# True for a large-dataset function: one whose inputs are encoded as signature tables.
function Test-JlLargeDatasetFunction {
    param($Fn)
    if (-not $Fn -or -not (Test-JlHasProperty $Fn 'inputs') -or -not $Fn.inputs) { return $false }
    foreach ($inp in @($Fn.inputs)) {
        if ((Test-JlHasProperty $inp 'schema') -and $inp.schema -eq 'signature-table') { return $true }
    }
    return $false
}

# Pick a size from a list. The texts are the approved ones (A for the owner, B for the partner).
function Read-JlPsiSizeChoice {
    param([string[]] $Choices)
    for ($i = 0; $i -lt $Choices.Count; $i++) {
        Write-Host ("  {0}) Up to {1} records" -f ($i + 1), $Choices[$i])
    }
    while ($true) {
        $pick = Read-JlValue "Choose (1-$($Choices.Count))"
        $n = 0
        if ([int]::TryParse($pick, [ref] $n) -and $n -ge 1 -and $n -le $Choices.Count) { return $Choices[$n - 1] }
        Write-JlWarn "Choose a number from 1 to $($Choices.Count)."
    }
}

# Creating a large-dataset permission: the data owner proposes the size (text A).
function Read-JlPsiSizeClass {
    Write-Host ""
    Write-Host "Dataset size"
    Write-JlInfo "Choose a size that fits the larger of the two datasets, yours or your partner's. A record is one row of your file. Your partner can confirm this size or increase it. Larger sizes cost more to run."
    return Read-JlPsiSizeChoice $script:JL_PSI_SIZE_CLASSES
}

# A size the partner has not confirmed yet. The partner confirms or increases it here (text B);
# the owner waits for that (text C). Nothing can be set up or encrypted before it is confirmed,
# because the platform withholds the table settings until then. Returns the permission as it
# stands afterwards.
function Invoke-JlPsiSizeStep {
    param([Parameter(Mandatory = $true)] $Perm, [Parameter(Mandatory = $true)][string] $PermissionId)
    if (-not (Test-JlHasProperty $Perm 'datasetSize') -or -not $Perm.datasetSize -or $Perm.datasetSize.status -ne 'proposed') {
        return $Perm
    }
    $proposed = [string] $Perm.datasetSize.size
    $role = ''
    if (Test-JlHasProperty $Perm 'yourRole') { $role = [string] $Perm.yourRole }

    if ($role -eq 'dataConsumer') {
        Write-Host ""
        Write-Host "Confirm the dataset size"
        Write-JlInfo "Your partner proposed comparing datasets of up to $proposed records. If your dataset has $proposed records or fewer, confirm this size: a larger size costs more to run and hides nothing extra. Increase it only if your dataset is larger."
        $larger = @($script:JL_PSI_SIZE_CLASSES | Select-Object -Skip ([array]::IndexOf($script:JL_PSI_SIZE_CLASSES, $proposed) + 1))
        Write-Host "  1) Confirm up to $proposed  [default]"
        if ($larger.Count -gt 0) { Write-Host "  2) Increase to" }
        $choice = Read-JlValue "Choose" '1'
        if ($choice -eq '2' -and $larger.Count -gt 0) {
            $chosen = Read-JlPsiSizeChoice $larger
            $null = Invoke-JlApi POST "/api/fhe-permissions/$PermissionId/dataset-size" -Body @{ action = 'increase'; datasetSize = $chosen }
            Write-JlSuccess "Dataset size: up to $chosen records."
        } else {
            $null = Invoke-JlApi POST "/api/fhe-permissions/$PermissionId/dataset-size" -Body @{ action = 'confirm' }
            Write-JlSuccess "Dataset size: up to $proposed records."
        }
        return (Get-JlPermission -PermissionId $PermissionId)
    }

    Write-JlInfo "Waiting for your partner to confirm the dataset size (up to $proposed records). Encryption can start once it's confirmed."
    Write-JlInfo "(Checking every 15 seconds. Ctrl+C stops; running this again picks up where it left off.)"
    while ($true) {
        Start-Sleep -Seconds 15
        $Perm = Get-JlPermission -PermissionId $PermissionId
        if ((Test-JlHasProperty $Perm 'datasetSize') -and $Perm.datasetSize -and $Perm.datasetSize.status -eq 'confirmed') { break }
        Write-JlWaitDot
    }
    Complete-JlWait
    if ($Perm.datasetSize.increased) {
        Write-JlInfo "Your partner increased the dataset size to up to $($Perm.datasetSize.size) records."
    }
    Write-JlSuccess "Dataset size: up to $($Perm.datasetSize.size) records."
    return $Perm
}

function New-JlPermission {
    param(
        [Parameter(Mandatory = $true)][string] $ProjectId,
        [Parameter(Mandatory = $true)][string] $FunctionSlug,
        [Parameter(Mandatory = $true)][string] $FunctionVersion,
        [Parameter(Mandatory = $true)][string] $ConsumerCollaborationId,
        [int]    $AllowedExecutions = 100,
        [ValidateSet('dataConsumer', 'dataOwner')][string] $ResultVisibility = 'dataConsumer',
        [string] $ExpirationDate = '',
        # A large-dataset function's dataset size ("64K"); empty for every other function.
        [string] $PsiSizeClass = ''
    )
    $body = @{
        projectId             = $ProjectId
        fheFunction           = $FunctionSlug
        functionVersion       = $FunctionVersion
        dataConsumerCompanyId = $ConsumerCollaborationId
        allowedExecutions     = $AllowedExecutions
        resultVisibility      = $ResultVisibility
        grantType             = 'external'
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpirationDate)) {
        $body['expirationDate'] = $ExpirationDate
    }
    if (-not [string]::IsNullOrWhiteSpace($PsiSizeClass)) {
        $body['datasetSize'] = $PsiSizeClass
    }

    $resp = Invoke-JlApi POST "/api/fhe-permissions" -Body $body
    $newId = ''
    if ($resp) {
        if     ((Test-JlHasProperty $resp 'permission') -and $resp.permission) { $newId = $resp.permission.id }
        elseif ((Test-JlHasProperty $resp 'id'))                               { $newId = $resp.id }
        elseif ((Test-JlHasProperty $resp 'permissionId'))                     { $newId = $resp.permissionId }
    }
    if ([string]::IsNullOrWhiteSpace($newId)) {
        Stop-JlWithError "Permission creation succeeded but no id was returned."
    }
    return $newId
}

# ============================================================================
# Rotation-key augmentation (phase 4.5)
# ============================================================================
# Drives the post-keysetup augmentation when the function-def's requiredEvalKeys
# includes "rotation". Identical contract and polling cadence on both sides;
# only the protocol role differs.

function Get-JlFunctionDefObject {
    param([string] $Path = '')
    if ([string]::IsNullOrWhiteSpace($Path)) {
        # On a first run there is no collaboration store yet, so JL_WORKDIR is empty and
        # Join-Path THROWS rather than returning a path that simply does not exist - which
        # killed run.ps1 before its first prompt on any machine without a working folder.
        # No workdir means no function definition, which is what every caller expects.
        if ([string]::IsNullOrWhiteSpace($script:JL_WORKDIR)) { return $null }
        $Path = Join-Path $script:JL_WORKDIR 'function-def.json'
    }
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

# The legacy default includes both keys. A function that omits "sum" (e.g.
# decision-tree v2) skips the sum contribution/combine/upload entirely, which
# avoids generating an oversized eval-sum key.
function Get-JlRequiredEvalKeys {
    param([string] $Path = '')
    $def = Get-JlFunctionDefObject $Path
    if ($null -eq $def) { return @('relinearization', 'sum') }
    if (-not ((Test-JlHasProperty $def 'requiredEvalKeys')) -or $null -eq $def.requiredEvalKeys) {
        return @('relinearization', 'sum')
    }
    return @($def.requiredEvalKeys)
}

function Test-JlFunctionRequiresRotationKeys {
    param([string] $Path = '')
    return ((Get-JlRequiredEvalKeys $Path) -contains 'rotation')
}

function Test-JlFunctionRequiresSumKeys {
    param([string] $Path = '')
    return ((Get-JlRequiredEvalKeys $Path) -contains 'sum')
}

# True if the function-def declares a "relinearization" eval key. Additive-only
# functions (federated-average) declare requiredEvalKeys: [], and for those the whole
# relin exchange - rounds 1, 2 and the final combine - must be skipped. The platform
# knows this and goes straight to awaiting-finalization, so a script that waits for
# relin-round1-continue waits forever.
function Test-JlFunctionRequiresRelinKeys {
    param([string] $Path = '')
    return ((Get-JlRequiredEvalKeys $Path) -contains 'relinearization')
}

# Evaluation keys this permission's function needs that the COLLABORATION cannot supply.
#
# Non-empty means keysetup is complete - the joint key really is built - and this permission
# still owes the rounds that build these keys. A collaboration is not limited by the scope of
# its first permission, so the answer is to run those rounds, not to start a new one.
#
# Empty on a platform that predates the field, which is the safe reading: the run proceeds
# exactly as it did before.
# Which half of the key ceremony this machine runs, for writing into config.env.
#
# Asks the PLATFORM. Returns the data-role default when the platform has no record, which is
# the old behaviour and is correct wherever the data role and the keysetup role agree.
function Get-JlKeysetupRoleForConfig {
    try {
        $state = Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup" -AllowFailure
        if ($state -and (Test-JlHasProperty $state 'yourKeysetupRole') -and $state.yourKeysetupRole) {
            Write-JlInfo "Keysetup role for this machine, as recorded by the platform: $($state.yourKeysetupRole)"
            return "$($state.yourKeysetupRole)"
        }
    } catch { }
    Write-JlInfo "The platform does not record who leads this ceremony; assuming '$($script:JL_DEFAULT_KEYSETUP_ROLE)'."
    return "$($script:JL_DEFAULT_KEYSETUP_ROLE)"
}

# The filename this machine's FHE secret share is stored under.
#
# Follows the KEYSETUP role, not the data role: on a reversed permission
# a party uses the other side's filename, which keeps the name describing the material it
# holds. Nothing is renamed and no compatibility shim is needed.
function Get-JlSecretShareFileForRole {
    param([string] $Role)
    switch ($Role) {
        'lead' { return 'fhe_secret_key.bin' }
        'main' { return 'my_share_secret.bin' }
        default { return '' }
    }
}

# Adopt the DATA role the platform reports for a permission, switching side profile if
# it is not the one we started with.
#
# The side we start as is a guess: it comes from which scenario bootstrap was run, or
# from the last collaboration's config.env. The permission's own `yourRole` is the
# answer, and a permission created in the other direction inside the same collaboration
# legitimately disagrees with the guess.
#
# Stopping on that disagreement would make a reversed permission unreachable from the
# scripts entirely. Roles are read from the platform, not remembered as a choice.
function Set-JlDataRoleFromPermission {
    param([string] $YourRole)
    $want = ''
    switch ($YourRole) {
        'dataOwner'    { $want = 'data-owner' }
        'dataConsumer' { $want = 'data-consumer' }
        ''             { return }   # platform did not say; keep what we have
        default { Stop-JlWithError "Permission reports an unknown role '$YourRole'." }
    }
    if ($want -eq $script:JULENNY_OUR_SIDE) { return }

    # No side yet (a brand-new collaboration) means there is nothing to contrast with.
    if ($script:JULENNY_OUR_SIDE) {
        Write-JlInfo "This permission makes this machine the $($want -replace '-', ' '), not the $($script:JULENNY_OUR_SIDE -replace '-', ' ')."
        Write-JlInfo "  Switching to the $want profile for the rest of this run."
    } else {
        Write-JlInfo "This permission makes this machine the $($want -replace '-', ' ')."
    }
    $env:JULENNY_OUR_SIDE = $want
    Import-JlSideProfile $want
}

# The function-def input role this machine supplies inputs for, from its DATA role.
#
# This one really is the data role: the function definition labels its inputs dataOwner
# or queryAnalyst, and which of the two this machine answers to is decided per
# permission, not by the key ceremony.
function Get-JlMyFunctionInputRole {
    switch ($script:JULENNY_OUR_SIDE) {
        'data-owner'    { return 'dataOwner' }
        'data-consumer' { return 'queryAnalyst' }
        default { Stop-JlWithError "Unknown JULENNY_OUR_SIDE='$($script:JULENNY_OUR_SIDE)'" }
    }
}

# True when this machine runs the LEAD half of the key ceremony.
#
# JULENNY_ROLE comes from config.env, where 00-init wrote what the platform reported.
# Do not substitute the data role: they are the same answer only while the permission
# runs in the direction the collaboration was created in.
function Test-JlAmKeysetupLead {
    return ($script:JULENNY_ROLE -eq 'lead')
}

# The declared eval keys this permission needs that the collaboration cannot supply.
#
# ALWAYS wrap the call in @( ) as well. PowerShell unwraps an empty array on return, so
# every `return @()` below reaches the caller as $null, and $null.Count throws under
# Set-StrictMode 2.0. Returning a sentinel instead would only move the problem.
function Get-JlMissingEvalKeys {
    $state = Get-JlKeysetupState
    if (-not $state) { return @() }
    if (-not (Test-JlHasProperty $state 'missingEvalKeys')) { return @() }
    return @($state.missingEvalKeys)
}

function Get-JlPendingRotationKeysetup {
    $state = Get-JlKeysetupState
    if ($null -eq $state) { return $null }
    if (-not ((Test-JlHasProperty $state 'pendingRotationKeySetup'))) { return $null }
    return $state.pendingRotationKeySetup
}

function Get-JlPendingRotationIndicesCsv {
    $prks = Get-JlPendingRotationKeysetup
    if ($null -eq $prks) { return '' }
    if (-not ((Test-JlHasProperty $prks 'indices')) -or $null -eq $prks.indices) { return '' }
    return (@($prks.indices) -join ',')
}

function Get-JlRotationStatus {
    $prks = Get-JlPendingRotationKeysetup
    if ($null -eq $prks) { return 'absent' }
    if (-not ((Test-JlHasProperty $prks 'status')) -or [string]::IsNullOrWhiteSpace($prks.status)) {
        return 'absent'
    }
    return $prks.status
}

function Wait-JlPendingRotationIndices {
    param(
        [string] $Description = 'platform to derive rotation indices'
    )
    Start-JlWait "Waiting for $Description..."
    while ($true) {
        $prks = $null
        try { $prks = Get-JlPendingRotationKeysetup } catch { $prks = $null }
        if ($null -ne $prks) {
            $n = 0
            if (((Test-JlHasProperty $prks 'indices')) -and $null -ne $prks.indices) {
                $n = @($prks.indices).Count
            }
            if ($n -gt 0) {
                Complete-JlWait
                Write-JlSuccess "Platform derived $n rotation indices."
                return
            }
            $status = ''
            if ((Test-JlHasProperty $prks 'status')) { $status = $prks.status }
            if ($status -eq 'complete') {
                Complete-JlWait
                Write-JlInfo "Platform derived an empty index set and transitioned to complete."
                Write-JlInfo "No rotation keys needed for this execution."
                return
            }
        }
        Write-JlWaitDot
        Start-Sleep -Seconds 15
    }
}

function Wait-JlRotationStatus {
    param(
        [Parameter(Mandatory = $true)][string] $TargetStatus
    )
    $lastStatus = ''
    Start-JlWait "Waiting for rotation keysetup status: $TargetStatus"
    while ($true) {
        $current = 'absent'
        try { $current = Get-JlRotationStatus } catch { $current = 'absent' }
        if ($current -eq $TargetStatus) {
            Complete-JlWait
            Write-JlSuccess "Rotation keysetup status is now '$TargetStatus'."
            return
        }
        # The current status is said once, and again only when it changes.
        if ($current -ne $lastStatus) {
            Complete-JlWait
            Write-JlInfo "Rotation keysetup status: $current"
            $lastStatus = $current
        }
        Write-JlWaitDot
        Start-Sleep -Seconds 15
    }
}

# Rotation rounds sit at the end of the round sequence. When a rotation keysetup
# is pending, the last three rounds are its own, so the base is totalRounds - 3.
function Get-JlRotationRoundOffset {
    param([Parameter(Mandatory = $true)][ValidateSet('round1', 'round1-continue', 'combine')][string] $Kind)

    $state = Get-JlKeysetupState
    $total = 0
    if ($state -and ((Test-JlHasProperty $state 'totalRounds')) -and $state.totalRounds) {
        $total = [int] $state.totalRounds
    }
    $prks = $null
    if ($state -and ((Test-JlHasProperty $state 'pendingRotationKeySetup'))) {
        $prks = $state.pendingRotationKeySetup
    }

    if ($null -eq $prks) { $base = $total } else { $base = $total - 3 }

    switch ($Kind) {
        'round1'          { return $base + 1 }
        'round1-continue' { return $base + 2 }
        'combine'         { return $base + 3 }
    }
}

# ============================================================================
# Dataset upload
# ============================================================================
# Windows PowerShell 5.1 has no -Form parameter (that is 6.1+), so the
# multipart body is assembled by hand as a byte array. This MUST stay bytes
# end to end: building it as a string would run the payload through .NET string
# encoding and corrupt any non-UTF8 byte, which is every ciphertext file.
function New-JlMultipartBody {
    param(
        [Parameter(Mandatory = $true)][string]    $FilePath,
        [Parameter(Mandatory = $true)][hashtable] $Fields,
        [Parameter(Mandatory = $true)][string]    $Boundary,
        [string] $FileFieldName = 'file'
    )
    $LF = "`r`n"
    $enc = New-Object System.Text.UTF8Encoding($false)
    $ms  = New-Object System.IO.MemoryStream

    function Write-Text {
        param([string] $Text)
        $b = $enc.GetBytes($Text)
        $ms.Write($b, 0, $b.Length)
    }

    $fileName = [System.IO.Path]::GetFileName($FilePath)
    Write-Text "--$Boundary$LF"
    Write-Text "Content-Disposition: form-data; name=`"$FileFieldName`"; filename=`"$fileName`"$LF"
    Write-Text "Content-Type: application/octet-stream$LF$LF"

    $fileBytes = [System.IO.File]::ReadAllBytes($FilePath)
    $ms.Write($fileBytes, 0, $fileBytes.Length)
    Write-Text $LF

    foreach ($k in $Fields.Keys) {
        Write-Text "--$Boundary$LF"
        Write-Text "Content-Disposition: form-data; name=`"$k`"$LF$LF"
        Write-Text ("{0}{1}" -f $Fields[$k], $LF)
    }
    Write-Text "--$Boundary--$LF"

    $bytes = $ms.ToArray()
    $ms.Dispose()
    return $bytes
}

# Uploads a dataset. Small files go in one multipart shot; larger ones use the
# signed-URL flow (upload-url -> PUT -> confirm) so the bytes bypass the API
# body cap. Kind is "plaintext" (raw input) or "ciphertext" (encrypted bundle).
# Returns the new dataset id.
function Send-JlDataset {
    param(
        [Parameter(Mandatory = $true)][string] $FilePath,
        [Parameter(Mandatory = $true)][string] $DatasetName,
        [ValidateSet('plaintext', 'ciphertext')][string] $Kind = 'plaintext',
        # Which function input this file is for. Recorded on the dataset so later pickers can
        # offer it for THIS input and not for every other one.
        [string] $InputName = ''
    )
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        Stop-JlWithError "Send-JlDataset: file not found: $FilePath"
    }
    $sizeBytes = (Get-Item -LiteralPath $FilePath).Length

    if ($sizeBytes -lt $script:JL_INLINE_THRESHOLD_BYTES) {
        Write-JlInfo ("Uploading {0} {1} as '{2}' (single-shot, {3} bytes)..." -f $Kind.ToUpper(), $FilePath, $DatasetName, $sizeBytes)

        $boundary = [System.Guid]::NewGuid().ToString()
        $body = New-JlMultipartBody -FilePath $FilePath -Boundary $boundary -Fields @{
            name      = $DatasetName
            kind      = $Kind
            inputName = $InputName
        }
        $uri = "$($script:JULENNY_API_BASE)/api/fhe-data-upload?permissionId=$($script:JULENNY_PERMISSION_ID)"
        try {
            $resp = Invoke-JlMultipartPost -Uri $uri -Body $body -Boundary $boundary `
                        -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY }
        } catch {
            Stop-JlWithError "Dataset upload failed: $(Get-JlHttpErrorDetail $_)"
        }
        $id = ''
        if ($resp -and ((Test-JlHasProperty $resp 'datasetId'))) { $id = $resp.datasetId }
        if ([string]::IsNullOrWhiteSpace($id)) {
            Stop-JlWithError "Dataset upload succeeded but no datasetId was returned."
        }
        return $id
    }

    Write-JlInfo ("Uploading {0} {1} as '{2}' via signed URL ({3} bytes, exceeds inline cap)..." -f $Kind.ToUpper(), $FilePath, $DatasetName, $sizeBytes)
    $urlResp = Invoke-JlApi POST "/api/fhe-data-upload/upload-url" -Body @{
        name         = $DatasetName
        permissionId = $script:JULENNY_PERMISSION_ID
    }
    $upUrl = ''
    $id = ''
    $upRange = ''
    if ($urlResp) {
        if ((Test-JlHasProperty $urlResp 'uploadUrl')) { $upUrl = $urlResp.uploadUrl }
        if ((Test-JlHasProperty $urlResp 'datasetId')) { $id    = $urlResp.datasetId }
        # The range the URL was signed over (for a single-file upload, the headroom left in the
        # plan's storage, not this file's size), so it goes back verbatim, as lib.sh does.
        if ((Test-JlHasProperty $urlResp 'contentLengthRange')) { $upRange = $urlResp.contentLengthRange }
    }
    if ([string]::IsNullOrWhiteSpace($upUrl) -or [string]::IsNullOrWhiteSpace($id)) {
        Stop-JlWithError "upload-url did not return both an uploadUrl and a datasetId."
    }

    $putHeaders = @{}
    if (-not [string]::IsNullOrWhiteSpace($upRange)) { $putHeaders['x-goog-content-length-range'] = $upRange }
    try {
        Invoke-WebRequest -Method PUT -Uri $upUrl -InFile $FilePath `
                          -ContentType 'application/octet-stream' -Headers $putHeaders `
                          -UseBasicParsing -ErrorAction Stop | Out-Null
    } catch {
        Stop-JlWithError "object storage PUT failed: $($_.Exception.Message) (a 403 here means the file is bigger than the $upRange bytes the URL was signed for: the plan's remaining storage)"
    }

    $confirm = Invoke-JlApi POST "/api/fhe-data-upload/confirm" -Body @{
        datasetId     = $id
        name          = $DatasetName
        kind          = $Kind
        fileName      = [System.IO.Path]::GetFileName($FilePath)
        permissionId  = $script:JULENNY_PERMISSION_ID
        inputName     = $InputName
        retentionDays = 90
    }
    $confirmedId = ''
    if ($confirm -and ((Test-JlHasProperty $confirm 'datasetId'))) {
        $confirmedId = $confirm.datasetId
    }
    if ([string]::IsNullOrWhiteSpace($confirmedId)) {
        Stop-JlWithError "Upload confirm succeeded but no datasetId was returned."
    }
    return $confirmedId
}

# True when EVERY input the function-def declares has a datasetId registered via
# /preferred-datasets. Gates execution: if the peer has not finished their
# 04-encrypt, the platform rejects the trigger, so it is nicer to gate here and
# let watch mode poll cleanly.
function Test-JlAllRequiredInputsDeclared {
    param([string] $FunctionDefPath = '')
    $def = Get-JlFunctionDefObject $FunctionDefPath
    if ($null -eq $def) { return $false }
    if (-not ((Test-JlHasProperty $def 'inputs')) -or $null -eq $def.inputs) { return $false }

    $resp = Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/preferred-datasets" -AllowFailure
    if ($null -eq $resp) { return $false }

    foreach ($input in @($def.inputs)) {
        $name = $input.name
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        if (-not ((Test-JlHasProperty $resp $name))) { return $false }
        $entry = $resp.$name
        if ($null -eq $entry) { return $false }
        if (-not ((Test-JlHasProperty $entry 'datasetId'))) { return $false }
        if ([string]::IsNullOrWhiteSpace($entry.datasetId)) { return $false }
    }
    return $true
}

# ============================================================================
# Session setup (phase 0)
# ============================================================================
# Function-agnostic: the function is picked from the platform's live list at run
# time rather than hardcoded, which is why one implementation backs every
# scenario. Both sides share this; the differences are which permissions each
# side can see and whether it may create one.

function Select-JlFunction {
    # LockScheme pins the list to one scheme instead of asking. A permission added to an
    # EXISTING collaboration must match that collaboration's joint key: there is one joint
    # key per collaboration, so a BFV function inside a CKKS collaboration would need a
    # second joint key and break the keysetup reuse the whole flow depends on. Offering
    # the choice there is offering a way to break it.
    param(
        [string] $Prompt = 'Pick a function',
        [ValidateSet('CKKS', 'BFV', '')]
        [string] $LockScheme = ''
    )

    if ($LockScheme) {
        $funcs = @(Get-JlFunctionsByScheme $LockScheme)
        $schemeLabel = $LockScheme
    } else {
        Write-Host ""
        Write-Host "Which scheme should the function use?"
        Write-Host "  1) CKKS  (real-valued analytics)"
        Write-Host "  2) BFV   (exact-integer functions)"
        Write-Host "  3) Any"
        while ($true) {
            $schemeChoice = Read-JlValue "Choose (1-3)" '1'
            if ($schemeChoice -in '1', '2', '3') { break }
            Write-JlWarn "Invalid choice: '$schemeChoice' (must be 1-3). Try again."
        }
        switch ($schemeChoice) {
            '1' { $funcs = @(Get-JlFunctionsByScheme 'CKKS'); $schemeLabel = 'CKKS' }
            '2' { $funcs = @(Get-JlFunctionsByScheme 'BFV');  $schemeLabel = 'BFV' }
            '3' { $funcs = @(Get-JlFunctions);                $schemeLabel = 'any' }
        }
    }
    if ($funcs.Count -eq 0) { Stop-JlWithError "No functions found for scheme '$schemeLabel'." }

    Write-Host ""
    Write-JlInfo "Functions available (scheme=$schemeLabel):"
    for ($i = 0; $i -lt $funcs.Count; $i++) {
        # Trim to the last whole word and say it was trimmed. A hard cut at 80 stops
        # mid-word, which reads like the description itself is broken.
        $desc = "$($funcs[$i].description)"
        if ($desc.Length -gt 80) { $desc = ($desc.Substring(0, 77) -replace '\s+\S*$', '') + '...' }
        Write-Host ("  [{0}] {1} v{2}  |  scheme: {3}  |  {4}" -f `
            ($i + 1), $funcs[$i].slug, $funcs[$i].version, $funcs[$i].scheme, $desc)
    }
    Write-Host ""

    if ($funcs.Count -eq 1) {
        Write-JlInfo "Only one function; selecting [1]."
        return $funcs[0]
    }
    $n = 0
    while ($true) {
        $pick = Read-JlValue "$Prompt (1-$($funcs.Count))" '1'
        if ([int]::TryParse($pick, [ref] $n) -and $n -ge 1 -and $n -le $funcs.Count) { break }
        Write-JlWarn "Invalid choice: '$pick' (must be 1-$($funcs.Count)). Try again."
    }
    return $funcs[$n - 1]
}

# -------- account-scoped API key and platform --------
# account.env remembers this working folder's API key AND the platform that issued it.
# A key belongs to one platform, so the two are kept together: with only the key saved,
# a folder used with any other platform fell back to https://julenny.net on every new
# setup and sent its key to the wrong place. Twin of lib.sh.
function Get-JlAccountValue([string]$Name) {
    $value = ''
    if (Test-Path -LiteralPath $script:JL_ACCOUNT_CONFIG) {
        foreach ($line in (Get-Content -LiteralPath $script:JL_ACCOUNT_CONFIG)) {
            if ($line -match ('^\s*' + [regex]::Escape($Name) + '\s*=\s*"?([^"]*)"?\s*$')) { $value = $Matches[1] }
        }
    }
    return $value
}

# The one platform this folder's existing collaborations use, or '' when there are none
# or they disagree. Lets a folder set up before the platform was remembered work out its
# own instead of assuming the default.
function Get-JlCollabPlatformOfFolder {
    $bases = @()
    if (Test-Path -LiteralPath $script:JL_COLLABS_DIR) {
        foreach ($cfg in (Get-ChildItem -LiteralPath $script:JL_COLLABS_DIR -Directory | ForEach-Object { Join-Path $_.FullName 'config.env' })) {
            if (-not (Test-Path -LiteralPath $cfg)) { continue }
            foreach ($line in (Get-Content -LiteralPath $cfg)) {
                if ($line -match '^\s*JULENNY_API_BASE\s*=\s*"?([^"]*)"?\s*$') { $bases += $Matches[1] }
            }
        }
    }
    $unique = @($bases | Sort-Object -Unique)
    if ($unique.Count -eq 1) { return $unique[0] }
    return ''
}

# Remember the key and its platform together.
function Save-JlAccountSettings {
    if (-not (Test-Path -LiteralPath $script:JL_ROOT)) {
        New-Item -ItemType Directory -Path $script:JL_ROOT -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($script:JL_ACCOUNT_CONFIG,
        "# JuLenny account-scoped settings: the API key and the platform it belongs to. Delete this file to be asked again.`r`n" +
        "JULENNY_API_KEY=`"$($script:JULENNY_API_KEY)`"`r`n" +
        "JULENNY_API_BASE=`"$($script:JULENNY_API_BASE)`"`r`n", $utf8NoBom)
    Write-JlInfo "Remembered for future runs: $($script:JL_ACCOUNT_CONFIG) (delete it to be asked again)"
}

# Session setup, for BOTH sides.
#
# There is no owner-only permission creation. The platform takes a permission's data
# owner from whoever posts it and only
# checks the caller is a party to the collaboration's joint key. Either member may
# create one, and doing so makes that machine the new permission's data owner. Which
# is how one collaboration comes to hold permissions running in both directions.
function Invoke-JlInitSession {
    if ($script:JL_SIDE_KNOWN) {
        Write-JlStep "JuLenny collaboration setup ($($script:JL_OUR_LABEL): $($script:JL_ROLE_LABEL))"
    } else {
        Write-JlStep "JuLenny collaboration setup"
    }

    # -------- API connection --------
    # Which platform, in this order (twin of 00-init.sh):
    #   1. JULENNY_API_BASE in the environment: an explicit choice, always announced.
    #   2. The platform this working folder remembers beside its API key (account.env).
    #   3. The one platform this folder's existing collaborations use: a folder set up
    #      before the platform was remembered. It is remembered from now on.
    #   4. https://julenny.net.
    # A wrong value sends every call to the wrong host, and the only symptoms are an
    # empty collaboration list or a refused key, so anything but the default is shown.
    $folderBase = Get-JlAccountValue 'JULENNY_API_BASE'
    if (-not $folderBase) { $folderBase = Get-JlCollabPlatformOfFolder }
    if ($env:JULENNY_API_BASE) {
        $script:JULENNY_API_BASE = $env:JULENNY_API_BASE
        if ($script:JULENNY_API_BASE -ne 'https://julenny.net') {
            Write-JlWarn "Using a non-default platform host from JULENNY_API_BASE:"
            Write-JlWarn "    $($script:JULENNY_API_BASE)"
            if (-not $folderBase) { Write-JlWarn "Clear JULENNY_API_BASE to use https://julenny.net." }
        }
        if ($folderBase -and $folderBase -ne $script:JULENNY_API_BASE) {
            Write-JlWarn "This working folder belongs to ${folderBase}: its API key and collaborations come from there."
            Write-JlWarn "JULENNY_API_BASE points at $($script:JULENNY_API_BASE) instead, so the key will probably be refused."
            Write-JlWarn "Clear JULENNY_API_BASE, or point JULENNY_WORKDIR at that platform's working folder."
        }
    } elseif ($folderBase) {
        $script:JULENNY_API_BASE = $folderBase
        if ($script:JULENNY_API_BASE -ne 'https://julenny.net') {
            Write-JlInfo "Platform remembered by this working folder: $($script:JULENNY_API_BASE)"
        }
    } else {
        $script:JULENNY_API_BASE = 'https://julenny.net'
    }

    # A key already in the environment wins, so the operator can supply it
    # without an interactive paste. Terminals vary in how they treat a pasted
    # secret at a hidden prompt, and this is the route a scripted run would use.
    $rememberedKey = Get-JlAccountValue 'JULENNY_API_KEY'

    if ($env:JULENNY_API_KEY) {
        $script:JULENNY_API_KEY = $env:JULENNY_API_KEY
        Write-JlInfo "Using JULENNY_API_KEY from the environment ($($script:JULENNY_API_KEY.Length) characters)."
    } elseif ($rememberedKey) {
        $script:JULENNY_API_KEY = $rememberedKey
        Write-JlInfo "Using the API key remembered for this machine ($($rememberedKey.Length) characters)."
        Write-JlInfo "Delete $($script:JL_ACCOUNT_CONFIG) to be asked again."
        # A folder that saved its key before the platform was remembered: once its own
        # collaborations say which platform it is, and that is the one in use, keep it.
        if (-not (Get-JlAccountValue 'JULENNY_API_BASE') -and $folderBase -and $folderBase -eq $script:JULENNY_API_BASE) {
            Save-JlAccountSettings
        }
    } else {
        if ($script:JL_SIDE_KNOWN) {
            $script:JULENNY_API_KEY = Read-JlSecret "$($script:JL_OUR_LABEL)'s API key (starts with sk_live_)"
        } else {
            $script:JULENNY_API_KEY = Read-JlSecret "Your JuLenny API key (starts with sk_live_)"
        }
        Save-JlAccountSettings
    }
    if (-not $script:JULENNY_API_KEY.StartsWith('sk_live_')) {
        Stop-JlWithError "API key must start with sk_live_"
    }
    Write-JlInfo "Platform: $($script:JULENNY_API_BASE)"

    # No side yet, on a first run before any permission has been picked: nothing to
    # prefer, so the list stays newest-first and nothing is flagged.
    $myRoleName = ''
    if ($script:JULENNY_OUR_SIDE -eq 'data-owner')         { $myRoleName = 'dataOwner' }
    elseif ($script:JULENNY_OUR_SIDE -eq 'data-consumer')  { $myRoleName = 'dataConsumer' }

    # -------- Pick or create a collaboration --------
    Write-JlStep "Fetching your collaborations..."
    $all = @(Get-JlCollaborations)

    # Primary signal is the platform's yourPermissionRoles array; permissionCount
    # is the fallback. permissionCount is already role-scoped by the view, so >0
    # means "I hold at least one permission of my role here". Filtering on
    # project ownership instead wrongly hides collabs the other party created.
    # A collaboration is only a container: the data owner is decided PER PERMISSION, so a
    # member holding no permission of this role here can still create the first one.
    # Listing only collaborations where this account already holds one made the
    # reversed-role case impossible - the picker showed nothing and offered only to
    # create a second collaboration. Ones where this account already has a permission of
    # its role come first; the rest are still listed, flagged, and selectable.
    $hasMyRole = {
        param($p)
        $roles = @()
        if ((Test-JlHasProperty $p 'yourPermissionRoles') -and $p.yourPermissionRoles) {
            $roles = @($p.yourPermissionRoles)
        }
        if (-not $myRoleName) { return $true }
        return (($roles -contains $myRoleName) -or ((Get-JlGrantCount $p) -gt 0))
    }
    $sorted      = @($all | Sort-Object createdAt -Descending)
    $withRole    = @($sorted | Where-Object { & $hasMyRole $_ })
    $withoutRole = @($sorted | Where-Object { -not (& $hasMyRole $_) })
    $mine        = @($withRole) + @($withoutRole)

    Write-Host ""
    if ($mine.Count -gt 0) {
        Write-JlInfo "Your active collaborations (newest first):"
        for ($i = 0; $i -lt $mine.Count; $i++) {
            # Identify the peer by collaboration id, not by company name. These scripts
            # authenticate with an API key, and the API does not give company names to
            # API keys - that is deliberate, so that an agent driving these steps never
            # learns who you are working with. The collaboration id is the public handle
            # the two sides already exchanged to set this up.
            #
            # WHICH field holds it depends on who CREATED the collaboration, not on who is
            # running this script. partnerCollaborationId always names the non-creator, so
            # reading it unconditionally printed THIS account's own id as the peer on every
            # collaboration it joined rather than created. Same trap, and same fix, as the
            # permission-creation path further down.
            $peer = $null
            if ((Test-JlHasProperty $mine[$i] 'yourRole') -and "$($mine[$i].yourRole)" -eq 'partner') {
                $peer = $mine[$i].ownerCollaborationId
                if (-not $peer) { $peer = $mine[$i].partnerCollaborationId }
            } else {
                $peer = $mine[$i].partnerCollaborationId
                if (-not $peer) { $peer = $mine[$i].ownerCollaborationId }
            }
            if (-not $peer) { $peer = '?' }
            $created = "$($mine[$i].createdAt)"
            if ($created.Length -gt 10) { $created = $created.Substring(0, 10) }
            $flag = ''
            if ($myRoleName -and $i -ge $withRole.Count) { $flag = "  |  no $myRoleName permission yet - pick to create the first one" }
            Write-Host ("  [{0}] {1}  |  peer: {2}  |  {3} permission(s)  |  keysetup: {4}  |  created {5}  |  id: {6}{7}" -f `
                ($i + 1), $mine[$i].name, $peer, (Get-JlGrantCount $mine[$i]), $mine[$i].keysetupState, $created, $mine[$i].id, $flag)
        }
    } else {
        Write-JlInfo "You are not a member of any active collaboration yet."
    }
    Write-Host "  n) Create a NEW collaboration and permission"
    Write-Host ""

    if ($mine.Count -eq 0) {
        # Do NOT default into creating one. An empty list usually means the other party
        # has not created the collaboration yet, or this machine is pointed at the wrong
        # account or host - not that a new collaboration is wanted. Auto-selecting 'n'
        # would silently create a duplicate the peer could not see, which is worse than
        # stopping, because the operator then waits on someone with nothing to answer.
        #
        # Either party can create a collaboration, so the same care applies on both sides.
        Write-JlWarn "No collaborations found for this account."
        Write-JlWarn "If $($script:JL_PEER_LABEL) has already created one and granted you a permission, check"
        Write-JlWarn "that this API key belongs to the account they invited, and that the platform"
        Write-JlWarn "host printed above is the right one."
        Write-Host ""
        $createNew = Read-JlValue "Create a NEW collaboration anyway? (y/N)" 'N'
        if ($createNew -match '^[Yy]') {
            $projectChoice = 'n'
        } else {
            Write-JlInfo "Nothing to do until a collaboration exists."
            exit 0
        }
    } else {
        while ($true) {
            $projectChoice = Read-JlValue "Pick a collaboration (1-$($mine.Count), or n)" '1'
            if ($projectChoice -match '^[Nn]$') { break }
            $n = 0
            if ([int]::TryParse($projectChoice, [ref] $n) -and $n -ge 1 -and $n -le $mine.Count) { break }
            Write-JlWarn "Invalid choice: '$projectChoice' (must be 1-$($mine.Count) or 'n'). Try again."
        }
    }

    $projectId = ''
    $permId = ''
    $jointKeyId = ''

    if ($projectChoice -match '^[Nn]$') {
        Write-JlStep "Creating a new collaboration + permission via API"
        # Creating makes this machine the data owner, so take that side's names now: the
        # questions below name the other side, and names left over from a previous permission
        # could name it backwards.
        Set-JlDataRoleFromPermission 'dataOwner'

        $fn = Select-JlFunction
        $fnSlug = $fn.slug
        $fnVersion = $fn.version

        # The operator types the PEER's Collaboration ID (XXXX-XXXX, shown on
        # their Company page). It goes straight to the API, which resolves it
        # internally: the toolkit never handles a raw company id.
        Write-Host ""
        Write-JlInfo "The partner company must already exist on the platform."
        Write-JlInfo "Ask $($script:JL_PEER_LABEL) for their Collaboration ID (format XXXX-XXXX,"
        Write-JlInfo "visible on their Company page in the JuLenny web UI)."
        # Ask until it works. A collaboration id is typed by hand from the partner's company
        # page, and ids are PER PLATFORM: the same partner has a different one on dev and on
        # prod, so pasting the wrong one is an ordinary mistake rather than a rare accident.
        # Ending the run over it threw away the API key entry, the scheme choice and the
        # function choice that came before.
        $projectId = ''
        $collabName = ''
        while (-not $projectId) {
            $partnerId = Read-JlValue "Partner ($($script:JL_PEER_LABEL)) Collaboration ID (XXXX-XXXX)"
            if (-not $partnerId) {
                Write-JlWarn "A Collaboration ID is required."
                continue
            }

            if (-not $collabName) {
                $defaultName = "$($script:JL_OUR_LABEL) x $($script:JL_PEER_LABEL) ($fnSlug, $(Get-Date -Format 'yyyy-MM-dd'))"
                $collabName = Read-JlValue "Collaboration name" $defaultName
            }

            Write-JlStep "Creating collaboration via POST /api/fhe-projects..."
            $projectId = New-JlCollaboration -PartnerCollaborationId $partnerId -Name $collabName
            if (-not $projectId) {
                Write-JlInfo "Check the id on $($script:JL_PEER_LABEL)'s Company page on THIS platform:"
                Write-JlInfo "  $($script:JULENNY_API_BASE)"
                Write-Host ""
            }
        }
        Write-JlSuccess "Collaboration created: $projectId"

        $allowed = Read-JlValue "How many executions should this permission allow?" '10'
        # Creating a permission makes THIS machine its data owner, whichever side script
        # was run, because the platform takes the owner from whoever posts it. So the
        # visibility question is the same on both sides, and is asked on both.
        Write-Host ""
        Write-Host "Who should see the plaintext result?"
        Write-Host "  1) The data consumer, $($script:JL_PEER_LABEL)  [default]"
        Write-Host "  2) The data owner, this machine"
        while ($true) {
            $visChoice = Read-JlValue "Choose (1-2)" '1'
            if ($visChoice -in '1', '2') { break }
            Write-JlWarn "Invalid choice: '$visChoice' (must be 1 or 2). Try again."
        }
        $visibility = 'dataConsumer'
        if ($visChoice -eq '2') { $visibility = 'dataOwner' }

        $expiration = Read-JlExpirationDate
        $sizeClass = ''
        if (Test-JlLargeDatasetFunction $fn) { $sizeClass = Read-JlPsiSizeClass }

        Write-JlStep "Creating permission via POST /api/fhe-permissions..."
        $permId = New-JlPermission -ProjectId $projectId -FunctionSlug $fnSlug `
                                   -FunctionVersion $fnVersion -ConsumerCollaborationId $partnerId `
                                   -AllowedExecutions ([int] $allowed) -ResultVisibility $visibility `
                                   -ExpirationDate $expiration -PsiSizeClass $sizeClass
        Write-JlSuccess "Permission created: $permId  ($fnSlug v$fnVersion)"
        # The platform takes a permission's data owner from whoever posts it, so this
        # machine is now the data owner of this one. Settle the side here rather than
        # waiting for the read-back below, so the prompts in between are accurate.
        Set-JlDataRoleFromPermission 'dataOwner'

    } else {
        $n = 0
        [void][int]::TryParse($projectChoice, [ref] $n)  # validated at the prompt
        $project = $mine[$n - 1]
        $projectId = $project.id
        if ((Test-JlHasProperty $project 'jointKeyId')) { $jointKeyId = $project.jointKeyId }
        Write-JlSuccess "Selected collaboration: $($project.name) ($projectId)"

        $perms = @(Get-JlPermissionsForJointKey $projectId)
        Write-Host ""
        if ($perms.Count -gt 0) {
            Write-JlInfo "Permissions under this collaboration:"
            # A collaboration holds permissions pointing in BOTH directions, and without
            # the role the list gives no clue which is which: the data role is decided per
            # permission, not per collaboration. The platform answers it as `yourRole`, so
            # print it. Field order matches the bash twin. A large-dataset
            # permission also shows its dataset size (null for every other function).
            for ($i = 0; $i -lt $perms.Count; $i++) {
                $sizeText = ''
                if ((Test-JlHasProperty $perms[$i] 'datasetSize') -and $perms[$i].datasetSize) {
                    $sizeText = "  |  size: up to $($perms[$i].datasetSize.size) records"
                    if ($perms[$i].datasetSize.status -ne 'confirmed') { $sizeText += ', not confirmed yet' }
                }
                Write-Host ("  [{0}] {1} v{2}  |  you: {3}  |  result to: {4}  |  keysetup: {5}  |  id: {6}{7}" -f `
                    ($i + 1), $perms[$i].fheFunction, $perms[$i].functionVersion,
                    (Get-JlSideLabel $perms[$i] 'yourRole'),
                    (Get-JlSideLabel $perms[$i] 'resultVisibility'),
                    $perms[$i].keysetupState, $perms[$i].id, $sizeText)
            }
        } else {
            Write-JlInfo "No permissions found under this collaboration."
        }
        Write-Host "  n) Create a NEW permission via the API"
        Write-Host "     (creating one makes this machine that permission's data owner)"
        Write-Host ""

        $default = '1'
        if ($perms.Count -eq 0) { $default = 'n' }
        while ($true) {
            $permChoice = Read-JlValue "Pick a permission (1-$($perms.Count), or n)" $default
            if ($permChoice -match '^[Nn]$') { break }
            $n = 0
            if ([int]::TryParse($permChoice, [ref] $n) -and $n -ge 1 -and $n -le $perms.Count) { break }
            Write-JlWarn "Invalid choice: '$permChoice' (must be 1-$($perms.Count) or 'n'). Try again."
        }

        if ($permChoice -match '^[Nn]$') {
            # Creating makes this machine the data owner, so take that side's names now: the
            # questions below name the other side, and names left over from a previous permission
            # could name it backwards.
            Set-JlDataRoleFromPermission 'dataOwner'
            # One joint key per collaboration, so a new permission must use the same scheme
            # as the permissions already here. Infer it from an existing one rather than
            # asking; only fall back to the prompt if there is nothing to read it from.
            $lockScheme = ''
            if ($perms.Count -gt 0 -and (Test-JlHasProperty $perms[0] 'cryptoContextSpec')) {
                $existingSpec = "$($perms[0].cryptoContextSpec)"
                if ($existingSpec -like 'ckks-*') { $lockScheme = 'CKKS' }
                elseif ($existingSpec -like 'bfv-*') { $lockScheme = 'BFV' }
                if ($lockScheme) {
                    Write-JlInfo "This collaboration's joint key is $lockScheme ($existingSpec); a new"
                    Write-JlInfo "permission must use the same scheme, so only $lockScheme functions are offered."
                }
            }
            if (-not $lockScheme) {
                Write-JlWarn "Could not infer this collaboration's scheme from its permissions."
            }
            $fn = Select-JlFunction -LockScheme $lockScheme
            # The partner is already known: this permission goes under a collaboration that
            # was set up with them, and the project carries their collaboration id. Asking
            # again invites a typo that would point the permission at the wrong company.
            # Only fall back to a prompt if the project somehow has no partner recorded.
            # WHICH field holds the counterparty depends on who created the project, not
            # on who is running this script. partnerCollaborationId is the non-creator;
            # ownerCollaborationId is the creator. Reading partnerCollaborationId
            # unconditionally named THIS account as its own partner whenever the other
            # side had created the collaboration, which is exactly the reversed-role case.
            $partnerId = ''
            $projectRole = ''
            if ((Test-JlHasProperty $project 'yourRole')) { $projectRole = "$($project.yourRole)" }
            if ($projectRole -eq 'partner') {
                if ((Test-JlHasProperty $project 'ownerCollaborationId')) { $partnerId = "$($project.ownerCollaborationId)" }
            } elseif ((Test-JlHasProperty $project 'partnerCollaborationId')) {
                $partnerId = "$($project.partnerCollaborationId)"
            }
            if ($partnerId) {
                Write-JlInfo "Partner ($($script:JL_PEER_LABEL)) Collaboration ID: $partnerId"
            } else {
                $partnerId = Read-JlValue "Partner ($($script:JL_PEER_LABEL)) Collaboration ID (XXXX-XXXX)"
            }
            if (-not $partnerId) { Stop-JlWithError "Partner Collaboration ID is required." }
            $allowed = Read-JlValue "How many executions should this permission allow?" '10'
            Write-Host ""
            Write-Host "Who should see the plaintext result?"
            Write-Host "  1) The data consumer ($($script:JL_PEER_LABEL))  [default]"
            Write-Host "  2) The data owner ($($script:JL_OUR_LABEL))"
            while ($true) {
                $visChoice = Read-JlValue "Choose (1-2)" '1'
                if ($visChoice -in '1', '2') { break }
                Write-JlWarn "Invalid choice: '$visChoice' (must be 1 or 2). Try again."
            }
            $visibility = 'dataConsumer'
            if ($visChoice -eq '2') { $visibility = 'dataOwner' }

            $expiration = Read-JlExpirationDate
            $sizeClass = ''
            if (Test-JlLargeDatasetFunction $fn) { $sizeClass = Read-JlPsiSizeClass }

            $permId = New-JlPermission -ProjectId $projectId -FunctionSlug $fn.slug `
                                       -FunctionVersion $fn.version -ConsumerCollaborationId $partnerId `
                                       -AllowedExecutions ([int] $allowed) -ResultVisibility $visibility `
                                       -ExpirationDate $expiration -PsiSizeClass $sizeClass
            Write-JlSuccess "Permission created: $permId"
            # As above: posting the permission makes this machine its data owner.
            Set-JlDataRoleFromPermission 'dataOwner'
        } else {
            $n = 0
            [void][int]::TryParse($permChoice, [ref] $n)  # validated at the prompt
            $permId = $perms[$n - 1].id
            if ((Test-JlHasProperty $perms[$n - 1] 'jointKeyId')) { $jointKeyId = $perms[$n - 1].jointKeyId }
            Write-JlSuccess "Selected permission: $permId"
        }
    }

    $script:JULENNY_PERMISSION_ID = $permId

    # -------- Resolve the joint key and activate the per-collab workdir --------
    if (-not $jointKeyId) {
        $perm = Get-JlPermission -PermissionId $permId
        if ($perm -and ((Test-JlHasProperty $perm 'jointKeyId'))) { $jointKeyId = $perm.jointKeyId }
    }
    if (-not $jointKeyId) {
        Stop-JlWithError "Could not resolve a jointKeyId for permission $permId."
    }
    Set-JlActiveJointKey $jointKeyId
    Write-JlSuccess "Workdir: $($script:JL_WORKDIR)"

    # -------- Re-fetch the permission for its derived fields --------
    $permObj = Get-JlPermission -PermissionId $permId
    # A large-dataset size still waiting for the partner is settled first: nothing below may
    # use the permission's table settings before it is confirmed.
    $permObj = Invoke-JlPsiSizeStep -Perm $permObj -PermissionId $permId
    $fnSlug    = $permObj.fheFunction
    $fnVersion = $permObj.functionVersion
    $ctxSpec   = $permObj.cryptoContextSpec
    $visibility = 'dataConsumer'
    if ((Test-JlHasProperty $permObj 'resultVisibility') -and $permObj.resultVisibility) {
        $visibility = $permObj.resultVisibility
    }

    # -------- Adopt the data role the platform reports for THIS permission --------
    # The side we started as is a guess; the permission's own yourRole is the answer,
    # and creating a permission here makes this machine its data owner whichever side
    # script was run. Taking it may switch the side profile, which is why the peer
    # collaboration-id field is read afterwards.
    $yourRole = ''
    if ((Test-JlHasProperty $permObj 'yourRole')) { $yourRole = "$($permObj.yourRole)" }
    Set-JlDataRoleFromPermission $yourRole

    $peerCollab = ''
    if ((Test-JlHasProperty $permObj $script:JL_PEER_COLLAB_FIELD)) {
        $peerCollab = $permObj.$($script:JL_PEER_COLLAB_FIELD)
    }

    Write-JlSuccess "Permission resolved: $permId  ($fnSlug v$fnVersion)"
    Write-JlInfo "  $($script:JL_OUR_LABEL) is:  $($script:JL_ROLE_LABEL)"
    if ($peerCollab) {
        Write-JlInfo "  $($script:JL_PEER_LABEL) (peer): $($script:JL_PEER_ROLE_LABEL), collab $peerCollab"
    }
    Write-JlInfo "  Result is visible to: $visibility"

    # -------- Function definition --------
    Write-JlStep "Fetching function definition from platform..."
    $fnDef = Invoke-JlApi GET "/api/functions/$fnSlug/$fnVersion/definition"
    $fnDefPath = Join-Path $script:JL_WORKDIR 'function-def.json'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($fnDefPath, (ConvertTo-Json $fnDef -Depth 30), $utf8NoBom)
    Write-JlSuccess "Function definition saved: $fnDefPath ($fnSlug v$fnVersion)"

    $scheme = ''
    if ((Test-JlHasProperty $fnDef 'scheme')) { $scheme = $fnDef.scheme }

    # -------- Signing keypair --------
    # Account-scoped and scheme-agnostic: generated once per machine and reused
    # across every collaboration.
    if (-not (Test-Path -LiteralPath $script:JL_SIGNING_DIR)) {
        New-Item -ItemType Directory -Force -Path $script:JL_SIGNING_DIR | Out-Null
    }
    if (-not (Test-Path -LiteralPath $script:JL_SIGNING_SECRET)) {
        Write-JlInfo "Generating signing keypair..."
        Invoke-JlCli @(
            'crypto', 'signing-keygen',
            '--output-secret', $script:JL_SIGNING_SECRET,
            '--output-public', $script:JL_SIGNING_PUBLIC
        )
        Write-JlSuccess "Signing keypair created."
    } else {
        Write-JlInfo "Reusing existing signing keypair at $($script:JL_SIGNING_SECRET)."
    }

    # -------- Register the signing public key --------
    Write-JlStep "Registering $($script:JL_OUR_LABEL)'s signing public key with the platform..."
    $pubHex = Get-JlFileHex $script:JL_SIGNING_PUBLIC
    if ($pubHex.Length -ne 64) {
        Stop-JlWithError "Signing public key hex is $($pubHex.Length) chars, expected 64."
    }
    Invoke-JlApi POST "/api/companies/me/fhe-public-keys" -Body @{
        cryptoContextSpec   = $ctxSpec
        signingPublicKeyHex = $pubHex
    } | Out-Null
    Write-JlSuccess "Signing public key registered for crypto context: $ctxSpec"

    # -------- Default input file --------
    $inputCsv = ''
    $sampleDir = Get-JlDataDir
    if ($sampleDir -and (Test-Path -LiteralPath $sampleDir)) {
        $first = @(Get-ChildItem -LiteralPath $sampleDir -File | Sort-Object Name)
        if ($first.Count -gt 0) { $inputCsv = $first[0].FullName }
    }

    # -------- Write config.env --------
    # Same KEY="value" format lib.sh reads, so the file is identical on both
    # platforms. Written fresh here rather than appended.
    $lines = @(
        "# JuLenny session config for $($script:JL_OUR_LABEL) ($($script:JL_ROLE_LABEL)).",
        "JULENNY_API_BASE=`"$($script:JULENNY_API_BASE)`"",
        "JULENNY_API_KEY=`"$($script:JULENNY_API_KEY)`"",
        "JULENNY_PROJECT_ID=`"$projectId`"",
        "JULENNY_JOINT_KEY_ID=`"$jointKeyId`"",
        "JULENNY_PERMISSION_ID=`"$permId`"",
        "JULENNY_OUR_SIDE=`"$($script:JULENNY_OUR_SIDE)`"",
        # Which half of the key ceremony this machine runs, as the PLATFORM records it -
        # not inferred from the data role. Lead and main build different key material and
        # produce different partial decryptions, and the assignment is fixed once, when the
        # joint key is built, so in a permission created in the other direction the data
        # owner is NOT the keysetup lead. Falls back to the data role when the platform has
        # no record, which is every joint key made before it kept one; those are not
        # backfilled, and the fallback is correct wherever the two roles agree.
        "JULENNY_ROLE=`"$(Get-JlKeysetupRoleForConfig)`"",
        "JULENNY_RESULT_VISIBILITY=`"$visibility`"",
        "JULENNY_SCHEME=`"$scheme`"",
        "JULENNY_CRYPTO_CONTEXT_SPEC=`"$ctxSpec`"",
        "JULENNY_INPUT_CSV=`"$($inputCsv -replace '\\', '\\')`"",
        "JULENNY_SIGNING_SECRET=`"$($script:JL_SIGNING_SECRET -replace '\\', '\\')`"",
        "JULENNY_SIGNING_PUBLIC=`"$($script:JL_SIGNING_PUBLIC -replace '\\', '\\')`""
    )
    [System.IO.File]::WriteAllText($script:JL_CONFIG, (($lines -join "`n") + "`n"), $utf8NoBom)
    Write-JlSuccess "Session config written to $($script:JL_CONFIG)"

    Write-Host ""
    Write-JlInfo "Next step (on this machine):"
    Write-Host "  run.ps1                # one-command driver"
    Write-Host "  01-keysetup-1.ps1      # or run the numbered scripts in order"
}

# ============================================================================
# Dataset encryption and upload (phase 4)
# ============================================================================
# One implementation for both sides; the caller passes its platform role. Each
# input is handled per the function-def's declared encoding and layout, which is
# what lets one script serve every scenario.

function Set-JlJsonMapEntry {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Key,
        [Parameter(Mandatory = $true)] $Value
    )
    $map = @{}
    if (Test-Path -LiteralPath $Path) {
        $existing = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        foreach ($p in $existing.PSObject.Properties) { $map[$p.Name] = $p.Value }
    }
    $map[$Key] = $Value
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, (ConvertTo-Json $map -Depth 10), $utf8NoBom)
}

function Invoke-JlEncryptAndUploadInputs {
    param([Parameter(Mandatory = $true)][ValidateSet('dataOwner', 'queryAnalyst')][string] $MyRole)

    $functionDefPath = Join-Path $script:JL_WORKDIR 'function-def.json'
    $pickFile        = Join-Path $script:JL_WORKDIR 'my_dataset_picks.json'
    # At the ROOT, not in the per-collaboration folder: the connector shares these two
    # maps and does not know the joint key id when it uploads. Dataset ids are unique
    # platform-wide, so one file at the top serves every collaboration.
    $csvMapFile      = Join-Path $script:JL_ROOT 'dataset_csv_map.json'
    $ptSidecar       = Join-Path $script:JL_WORKDIR 'my_plaintext_paths.json'

    $def = Get-JlFunctionDefObject $functionDefPath
    if ($null -eq $def) {
        Stop-JlWithError "Function-def not found at $functionDefPath. Re-run 00-init.ps1."
    }

    Write-JlStep "$($script:JL_OUR_LABEL): pick datasets for $MyRole inputs"

    $myInputs = @()
    if ((Test-JlHasProperty $def 'inputs') -and $def.inputs) {
        $myInputs = @($def.inputs | Where-Object { $_.role -eq $MyRole })
    }
    if ($myInputs.Count -eq 0) {
        Write-JlInfo "Function declares no $MyRole inputs. Nothing to upload here."
        return
    }
    Write-JlInfo "Function requires $($myInputs.Count) $MyRole input(s)."

    # -------- Joint public key, only needed if some input is encrypted --------
    $jointPk = ''
    $hasCiphertextInput = $false
    foreach ($inp in $myInputs) {
        $enc = "$($inp.encoding)"
        $lay = "$($inp.layout)"
        if ((-not $enc.StartsWith('plaintext-')) -or ($lay -eq 'encrypted-bundle')) {
            $hasCiphertextInput = $true
            break
        }
    }
    if ($hasCiphertextInput) {
        foreach ($cand in @((Join-Path $script:JL_KEYS_DIR 'joint_public_key.bin'),
                            (Join-Path $script:JL_PEER_DIR 'joint-pk.bin'))) {
            if (Test-Path -LiteralPath $cand) { $jointPk = $cand; break }
        }
        if (-not $jointPk) {
            Write-JlInfo "Fetching joint public key from platform..."
            $perm = Get-JlPermission
            $jointKeyId = ''
            if ($perm -and ((Test-JlHasProperty $perm 'jointKeyId'))) { $jointKeyId = $perm.jointKeyId }
            if ([string]::IsNullOrWhiteSpace($jointKeyId)) {
                Stop-JlWithError "Permission has no jointKeyId. Keysetup may not be complete."
            }
            $jointPk = Join-Path $script:JL_KEYS_DIR 'joint_public_key.bin'
            Save-JlApiFile -Path "/api/fhe-joint-keys/$jointKeyId/public-key" -OutFile $jointPk
            Write-JlSuccess "Joint pk downloaded -> $jointPk"
        }
    }

    # -------- Per-input loop --------
    $picks = @{}
    foreach ($inp in $myInputs) {
        $inputName = $inp.name
        $inputEnc  = "$($inp.encoding)"
        # The hashing choice lives in `schema`, NOT `encoding`. They are different fields
        # with different vocabularies: the overlap family is encoding 'integer-packed' and
        # schema 'indicator-hash'. Gating the column question on `encoding` compared a
        # schema name against an encoding name, so it matched nothing and the question was
        # never asked.
        $inputSchema = "$($inp.schema)"
        $inputLay  = "$($inp.layout)"
        $isBundle    = ($inputLay -eq 'encrypted-bundle')
        $isPlaintext = ($inputEnc.StartsWith('plaintext-') -and -not $isBundle)

        Write-Host ""
        Write-Host "============================================================"
        if ($isBundle) {
            Write-Host " INPUT '$inputName' (encrypted bundle via recipe, role: $MyRole)"
        } elseif ($isPlaintext) {
            Write-Host " INPUT '$inputName' (PLAINTEXT, role: $MyRole)"
        } else {
            Write-Host " INPUT '$inputName' (ciphertext, role: $MyRole)"
        }
        Write-Host "============================================================"

        # A stated value limit (statedValueLimit on the input, an unsigned field) is said in
        # advance. Nothing reads or counts the data against it.
        $limit = $null
        if (Test-JlHasProperty $inp 'statedValueLimit') { $limit = $inp.statedValueLimit }
        if (($limit -is [int] -or $limit -is [long]) -and $limit -gt 0) {
            Write-JlInfo "This function is limited to $limit values per side."
        }

        # The itemized result's layout (encoding plaintext-party-tag): which side's table the
        # result comes back in. The permission's "who sees the result" already settles it, so it
        # is written and sent here, never asked: a person could only get it wrong.
        $tagDatasetId = ''
        if ($inputEnc -eq 'plaintext-party-tag') {
            $tag = Get-JlViewerPartyTag
            $tagFile = Join-Path $script:JL_WORKDIR "viewer-side-$tag.txt"
            [System.IO.File]::WriteAllText($tagFile, "$tag`n", (New-Object System.Text.UTF8Encoding($false)))
            Write-JlInfo "The result comes back in side $tag's layout, the side that sees it. Set from the permission; nothing to choose."
            $tagDatasetId = Send-JlDataset -FilePath $tagFile -DatasetName "$($script:JL_OUR_LABEL) $inputName side $tag" -Kind 'plaintext' -InputName $inputName
        }

        # Offer datasets already uploaded under this collaboration.
        $existing = @(Get-JlMyDatasetsInProject -InputName $inputName)
        $pickedId = $tagDatasetId
        if (-not $pickedId -and $existing.Count -gt 0) {
            Write-JlInfo "Existing dataset(s) in this project:"
            # Show the COLUMN CHOICE on every line. Two ciphertexts of the same CSV, one
            # hashed on all columns and one on column 2, are otherwise indistinguishable
            # here, and picking the one the peer did not use returns 0 matches with no
            # error. The choice was printed only after the pick, which is too late to
            # choose by. Twin of the jq list in 04-encrypt.sh.
            $colsMapForList = $null
            $colsFileForList = Join-Path $script:JL_ROOT 'dataset_columns.json'
            if (Test-Path -LiteralPath $colsFileForList) {
                try { $colsMapForList = Get-Content -LiteralPath $colsFileForList -Raw | ConvertFrom-Json } catch { }
            }
            for ($i = 0; $i -lt $existing.Count; $i++) {
                $created = '?'
                if ((Test-JlHasProperty $existing[$i] 'createdAt') -and $existing[$i].createdAt) {
                    $created = "$($existing[$i].createdAt)".Substring(0, [Math]::Min(10, "$($existing[$i].createdAt)".Length))
                }
                $cols = 'not recorded'
                if ($null -ne $colsMapForList -and (Test-JlHasProperty $colsMapForList $existing[$i].id)) {
                    $cols = "$($colsMapForList.($existing[$i].id))"
                }
                Write-Host ("  {0}) {1}  |  columns: {2}  (id: {3}, uploaded {4})" -f ($i + 1), $existing[$i].name, $cols, $existing[$i].id, $created)
            }
            Write-Host "  u) Upload a NEW dataset"
            Write-Host ""

            $defaultPick = '1'
            if ($env:JULENNY_NEW_TEST -eq '1') { $defaultPick = 'u' }
            $n = 0
            while ($true) {
                $choice = Read-JlValue "Pick for '$inputName' (1-$($existing.Count), or u)" $defaultPick
                if ($choice -match '^[Uu]$') { break }
                if ([int]::TryParse($choice, [ref] $n) -and $n -ge 1 -and $n -le $existing.Count) { break }
                Write-JlWarn "Invalid choice: '$choice' (must be 1-$($existing.Count) or 'u'). Try again."
            }

            if ($choice -notmatch '^[Uu]$') {
                $pickedId = $existing[$n - 1].id
                Write-JlSuccess "Selected existing '$($existing[$n - 1].name)' ($pickedId) for '$inputName'."

                # The column choice belongs to the DATASET, decided when it was encrypted,
                # so reusing one must not ask again: a different answer here would describe
                # bytes that were hashed another way. A dataset encrypted on another machine
                # has no record on this one though, so ask exactly once and only then.
                if ($inputSchema -eq 'indicator-hash') {
                    $colsFile = Join-Path $script:JL_ROOT 'dataset_columns.json'
                    $recalled = ''
                    if (Test-Path -LiteralPath $colsFile) {
                        try {
                            $cm = Get-Content -LiteralPath $colsFile -Raw | ConvertFrom-Json
                            if (Test-JlHasProperty $cm $pickedId) { $recalled = "$($cm.$pickedId)" }
                        } catch { }
                    }
                    if ($recalled) {
                        Write-JlInfo "Columns recorded for this dataset at encrypt time: $recalled"
                    } else {
                        Write-JlWarn "Nothing is recorded about which columns this dataset was hashed on."
                        Write-JlWarn "  It was encrypted on another machine, or by another tool."
                        Write-JlWarn "  Answer with the SAME columns that were used then, or nothing will match."
                        $reuseCols = Read-JlColumnChoice -InputName $inputName -FilePath ''
                        if (-not $reuseCols) { $reuseCols = 'all' }
                        Set-JlJsonMapEntry -Path $colsFile -Key $pickedId -Value $reuseCols
                        Write-JlInfo "Remembered column choice '$reuseCols' for dataset $pickedId."
                    }
                }
            }
        }

        if (-not $pickedId) {
            $default = ''
            if ($script:JULENNY_INPUT_CSV) { $default = $script:JULENNY_INPUT_CSV }
            $inputFile = Select-JlDataFile "Pick the file for input '$inputName'" $default

            if ($inputFile -ne $default) { Set-JlConfigValue 'JULENNY_INPUT_CSV' $inputFile }

            # Name the source file, not just the input and the date. The old default was
            # "<side> <input> (<date>)", so every upload for the same input on the same day
            # collided and the picker showed several identically-named datasets with no way
            # to tell which file each held. The default is what people actually accept.
            $datasetName = Read-JlValue "Display name for the uploaded dataset" `
                                        "$($script:JL_OUR_LABEL) $inputName $([System.IO.Path]::GetFileName($inputFile)) ($(Get-Date -Format 'yyyy-MM-dd'))"

            $base = [System.IO.Path]::GetFileName($inputFile)

            if ($isBundle) {
                # recipe-encode (cleartext) -> encrypt under the joint key -> upload
                if (-not $jointPk) { Stop-JlWithError "encrypted-bundle input needs the joint public key, but none was fetched." }
                if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
                    Stop-JlWithError "node is required to run the encodingRecipe executor (_core/recipe/recipe-encode.mjs)."
                }
                Write-Host ""
                Write-Host "============================================================"
                Write-Host " ENCODING + ENCRYPTING BUNDLE FOR '$inputName': $inputFile"
                Write-Host "============================================================"

                $bundleInput = Join-Path $script:JL_KEYS_DIR "$base.$inputName.bundle-input.json"
                $recipe = Join-Path $script:JL_CORE_DIR 'recipe\recipe-encode.mjs'
                if (-not (Test-Path -LiteralPath $recipe)) {
                    Stop-JlWithError "Recipe executor not found at $recipe"
                }
                & node $recipe $functionDefPath $inputName $inputFile $bundleInput
                if ($LASTEXITCODE -ne 0) { Stop-JlWithError "recipe executor failed for '$inputName'." }

                $bundleBin = Join-Path $script:JL_KEYS_DIR "$base.$inputName.bundle.bin"
                Invoke-JlCli @(
                    'crypto', 'encrypt',
                    '--function-def',      $functionDefPath,
                    '--input-name',        $inputName,
                    '--input',             $bundleInput,
                    '--joint-public-key',  $jointPk,
                    '--output',            $bundleBin
                )
                Write-JlSuccess "Encrypted bundle: $bundleBin ($((Get-Item -LiteralPath $bundleBin).Length) bytes)"
                $pickedId = Send-JlDataset -FilePath $bundleBin -DatasetName $datasetName -Kind 'ciphertext' -InputName $inputName
                Write-JlSuccess "Uploaded encrypted bundle '$datasetName' ($pickedId)."

            } elseif ($inputSchema -eq 'signature-table') {
                # Large-dataset input: signature tables sized by the PERMISSION's
                # dataset size, this party's role from the input's position, and only the
                # encoder's platformReport sent with the upload (no record counts).
                Write-Host ""
                Write-Host "============================================================"
                Write-Host " ENCRYPTING '$inputName' FOR A LARGE-DATASET COMPARISON: $inputFile"
                Write-Host "    $((Get-Item -LiteralPath $inputFile).Length) bytes"
                Write-Host "============================================================"
                $colChoice = Read-JlColumnChoice -InputName $inputName -FilePath $inputFile
                $ciphertext = Join-Path $script:JL_KEYS_DIR "$base.$inputName.psi.bin"
                $psiReport = "$ciphertext.report.json"
                Invoke-JlPsiEncryptInput -CsvPath $inputFile -FunctionDefPath $functionDefPath -Def $def `
                    -InputName $inputName -JointPk $jointPk -Output $ciphertext -Report $psiReport -Columns $colChoice
                $pickedId = Send-JlPsiDataset -Output $ciphertext -Report $psiReport -DatasetName $datasetName -InputName $inputName
                if (-not $pickedId) { Stop-JlWithError "Upload finished but no datasetId was returned." }
                Write-JlSuccess "Uploaded as '$datasetName' ($pickedId)."
                # Recorded for the large itemized viewer, which rebuilds its own table from the
                # CSV (the placement is a function of the record set) to name the matched records.
                Set-JlJsonMapEntry -Path $csvMapFile -Key $pickedId -Value $inputFile
                $recordedCols = if ($colChoice) { $colChoice } else { 'all' }
                Set-JlJsonMapEntry -Path (Join-Path $script:JL_ROOT 'dataset_columns.json') `
                                   -Key $pickedId -Value $recordedCols

            } elseif ($isPlaintext) {
                Write-Host ""
                Write-Host "============================================================"
                Write-Host " UPLOADING PLAINTEXT FILE FOR '$inputName': $inputFile"
                Write-Host "    encoding=$inputEnc, $((Get-Item -LiteralPath $inputFile).Length) bytes"
                Write-Host "============================================================"
                $pickedId = Send-JlDataset -FilePath $inputFile -DatasetName $datasetName -Kind 'plaintext' -InputName $inputName
                Write-JlSuccess "Uploaded plaintext '$datasetName' ($pickedId)."

                # Sidecar: phase 4.5 re-derives rotation indices from these files
                # to cross-check the platform, and needs the dataset id too.
                Set-JlJsonMapEntry -Path $ptSidecar -Key $inputName `
                                   -Value ([ordered]@{ path = $inputFile; datasetId = $pickedId })

            } else {
                Write-Host ""
                Write-Host "============================================================"
                Write-Host " ENCRYPTING FILE FOR '$inputName': $inputFile"
                Write-Host "    encoding=$inputEnc, $((Get-Item -LiteralPath $inputFile).Length) bytes"
                Write-Host "============================================================"

                # Hash-based inputs can match on a subset of columns. Ask once, here, and
                # remember it: resolve must rehash exactly the same way or it matches nothing
                # and reports zero with no error.
                $colChoice = ''
                if ($inputSchema -eq 'indicator-hash') {
                    $colChoice = Read-JlColumnChoice -InputName $inputName -FilePath $inputFile
                }

                $ciphertext = Join-Path $script:JL_KEYS_DIR "$base.$inputName.enc.bin"
                $encryptArgs = @(
                    'crypto', 'encrypt',
                    '--input',            $inputFile,
                    '--joint-public-key', $jointPk,
                    '--output',           $ciphertext,
                    '--function-def',     $functionDefPath,
                    '--input-name',       $inputName
                )
                if ($colChoice) {
                    $encryptArgs += @('--columns', $colChoice)
                    Write-JlInfo "Matching on column(s): $colChoice"
                }
                Invoke-JlCli $encryptArgs
                Write-JlSuccess "Encrypted: $ciphertext ($((Get-Item -LiteralPath $ciphertext).Length) bytes)"

                $pickedId = Send-JlDataset -FilePath $ciphertext -DatasetName $datasetName -Kind 'ciphertext' -InputName $inputName
                Write-JlSuccess "Uploaded as '$datasetName' ($pickedId)."

                # Remember which cleartext file produced this dataset, so the
                # viewer flow can resolve indicator slots back to record names
                # without asking. Written on BOTH sides: with resultVisibility
                # dataOwner the owner is the viewer and needs it too. (The bash
                # version only writes this on the consumer side.)
                Set-JlJsonMapEntry -Path $csvMapFile -Key $pickedId -Value $inputFile
                Write-JlInfo "Mapped dataset $pickedId -> $inputFile in $csvMapFile."
                # Record the choice EVEN WHEN it was all columns. That is what lets the
                # resolve step tell "all columns, deliberately" apart from "nothing is
                # known about this dataset", and ask only in the second case.
                $recordedCols = if ($colChoice) { $colChoice } else { 'all' }
                Set-JlJsonMapEntry -Path (Join-Path $script:JL_ROOT 'dataset_columns.json') `
                                   -Key $pickedId -Value $recordedCols
                Write-JlInfo "Remembered column choice '$recordedCols' for dataset $pickedId."
            }
        }

        Write-JlInfo "Declaring '$inputName' = $pickedId on the platform..."
        Invoke-JlApi PUT "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/preferred-datasets/$inputName" `
                     -Body @{ datasetId = $pickedId } | Out-Null
        Write-JlSuccess "Platform now knows: $inputName -> $pickedId."

        $picks[$inputName] = $pickedId
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($pickFile, (ConvertTo-Json $picks -Depth 5), $utf8NoBom)

    Write-Host ""
    Write-JlSuccess "$($script:JL_OUR_LABEL)'s dataset picks for this execution:"
    foreach ($k in $picks.Keys) { Write-Host ("   {0} -> {1}" -f $k, $picks[$k]) }
    Write-JlInfo "Saved to $pickFile (local to this machine)."
}

# ============================================================================
# Keysetup finalization (phase 3)
# ============================================================================
# lead/03 and main/03 are 95% identical in bash. Here the shared work lives in
# one function and the two scripts just call it, so the combines cannot drift
# apart between sides.
#
# CRITICAL: the combines always pass share-a = the LEAD's share and
# share-b = the MAIN's share, on BOTH machines. The ordering is by role, not by
# "mine first". Both sides must produce byte-identical keys, because the
# platform compares their SHA-256 hashes to decide the keysetup is sound.

# Ask before uploading. These keys belong to the COLLABORATION and never change, so a
# second permission in the same collaboration was re-sending identical bytes - about
# 154 MB across the two parties once a 77 MB sum key is involved. Sending the digest lets
# the platform answer "already stored" with the object it holds, and the PUT is skipped.
# An EMPTY UploadUrl in the returned pair means exactly that. Twin of
# request_final_key_upload_url in 03-finalize-keysetup.sh.
#
# $Path is the file about to be sent: the platform signs the URL with an
# x-goog-content-length-range of exactly that many bytes, and Send-JlBlobToStorage
# sends the same header from the same file, so the two agree by construction.
function Request-JlFinalKeyUploadUrl {
    param(
        [Parameter(Mandatory = $true)][string] $KeyType,
        [Parameter(Mandatory = $true)][string] $Path,
        [string] $Sha256Hex = ''
    )
    $body = @{ keyType = $KeyType; declaredBytes = (Get-Item -LiteralPath $Path).Length }
    if ($Sha256Hex) { $body.sha256Hex = $Sha256Hex }
    $resp = Invoke-JlApi POST "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup/final-keys/upload-url" `
                         -Body $body
    $url = ''
    $key = ''
    $already = $false
    if ($resp) {
        if ((Test-JlHasProperty $resp 'uploadUrl'))     { $url = $resp.uploadUrl }
        if ((Test-JlHasProperty $resp 'objectKey'))     { $key = $resp.objectKey }
        if ((Test-JlHasProperty $resp 'alreadyStored')) { $already = [bool] $resp.alreadyStored }
    }
    if ($already) {
        if ([string]::IsNullOrWhiteSpace($key)) {
            Stop-JlWithError "upload-url said alreadyStored for $KeyType but returned no objectKey."
        }
        return @{ UploadUrl = ''; ObjectKey = $key; AlreadyStored = $true }
    }
    if ([string]::IsNullOrWhiteSpace($url) -or [string]::IsNullOrWhiteSpace($key)) {
        Stop-JlWithError "upload-url for $KeyType did not return both an uploadUrl and an objectKey."
    }
    return @{ UploadUrl = $url; ObjectKey = $key; AlreadyStored = $false }
}

function Send-JlBlobToStorage {
    param(
        [Parameter(Mandatory = $true)][string] $Url,
        [Parameter(Mandatory = $true)][string] $Path
    )
    $bytes = (Get-Item -LiteralPath $Path).Length
    try {
        Invoke-WebRequest -Method PUT -Uri $Url -InFile $Path `
            -ContentType 'application/octet-stream' `
            -Headers @{ 'x-goog-content-length-range' = "0,$bytes" } `
            -UseBasicParsing -ErrorAction Stop | Out-Null
    } catch {
        Stop-JlWithError "object storage PUT failed for ${Path}: $($_.Exception.Message) (a 403 here means the size bound the URL was signed with, 0,$bytes, does not match what was sent)"
    }
}

# Lowercase hex, matching sha256sum. Get-FileHash returns uppercase, and the
# platform compares these strings against the peer's.
function Get-JlSha256 {
    param([Parameter(Mandatory = $true)][string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
}

# ---- verify the local public keys against the platform (twin in lib.sh) ----
#
# Local key files are not trusted blindly. A rotation key built for an index set that
# has since changed looks exactly like a current one on disk, and without a comparison
# the divergence only shows up much later as a rotation round that never completes.
# This asks the platform what each public key SHOULD be and replaces anything that differs.
#
# PUBLIC KEYS ONLY. The secret share and the signing secret are never uploaded anywhere, so
# there is nothing to compare them with and nothing to re-fetch. Losing one of those is a
# different problem, answered in docs/keys-and-backup.md.
#
# Never fatal. A stale key fixed here saves a failed run; a manifest that cannot be read
# must not stop a run that would otherwise work.
function Invoke-JlVerifyLocalKeys {
    # -AllowFailure matters here: a platform that predates this endpoint answers 404, and
    # without it Invoke-JlApi would stop the run over a check that is meant to help it.
    $manifest = Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/key-manifest" -AllowFailure
    if (-not $manifest -or -not $manifest.keys) {
        Write-JlInfo "Key manifest unavailable; skipping the local key check."
        return
    }

    # Key type -> the name the scripts store it under. Not derived: 'joint_relin_key' is
    # written as final_relin_key.bin, and a guess would report a good key as missing and
    # then overwrite it.
    $keyFiles = @{
        joint_public_key = 'joint_public_key.bin'
        joint_relin_key  = 'final_relin_key.bin'
        eval_sum_key     = 'final_sum_key.bin'
        rotation         = 'rotation-combined.bin'
    }

    # The manifest can exist with NOTHING in it: on a fresh permission where only one
    # side has finalized so far, the platform answers with an empty keys object. The
    # guard above only proves `keys` is present, and under Set-StrictMode 2.0 reading
    # .Name off an empty property collection is a terminating error, which would kill
    # the run right after a successful finalize. The bash twin has no such trap.
    # Accumulate with foreach. Do NOT reach for .Name or .Count on the property
    # collection: on an object with zero properties both are terminating errors under
    # Set-StrictMode 2.0, which is the trap described on Test-JlHasProperty. foreach over
    # an empty or null collection simply does not iterate.
    $keyTypes = @()
    foreach ($pr in $manifest.keys.PSObject.Properties) { $keyTypes += $pr.Name }
    if ($keyTypes.Count -eq 0) {
        Write-JlInfo "No checksums available yet; nothing to check."
        return
    }

    $checked = 0
    $repaired = 0
    foreach ($keyType in $keyTypes) {
        $entry = $manifest.keys.$keyType
        $file  = if ($keyFiles.ContainsKey($keyType)) { $keyFiles[$keyType] } else { "$keyType.bin" }
        $path  = Join-Path $script:JL_KEYS_DIR $file
        $want  = "$($entry.sha256Hex)"
        $url   = "$($entry.downloadUrl)"

        if (-not $want) {
            # Registered by a toolkit that predates the digest. Say so rather than implying
            # a check happened.
            Write-JlInfo "  $keyType`: no checksum on the platform, cannot be checked."
            continue
        }

        $checked++
        $have = ''
        if (Test-Path -LiteralPath $path) { $have = Get-JlSha256 $path }
        if ($have -eq $want) { continue }

        if (-not $url) {
            Write-JlWarn "  $keyType`: local copy differs from the platform and no download URL was offered."
            continue
        }
        if (-not $have) {
            Write-JlInfo "  $keyType`: not on this machine, fetching..."
        } else {
            Write-JlWarn "  $keyType`: the local copy is NOT the key this collaboration agreed on. Replacing it."
        }
        New-Item -ItemType Directory -Force -Path $script:JL_KEYS_DIR | Out-Null
        $tmp = "$path.tmp"
        try {
            Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -ErrorAction Stop | Out-Null
        } catch {
            Write-JlWarn "  $keyType`: download failed; leaving the existing file alone."
            Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
            continue
        }
        if ((Get-JlSha256 $tmp) -ne $want) {
            # A truncated download replacing a good key is worse than no repair at all.
            Write-JlWarn "  $keyType`: the downloaded file does not match its checksum; keeping the old one."
            Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
            continue
        }
        Move-Item -LiteralPath $tmp -Destination $path -Force
        $repaired++
        Write-JlSuccess "  $keyType`: refreshed from the platform."
    }

    if ($checked -eq 0) {
        Write-JlInfo "No checksums available yet; nothing to check."
    } elseif ($repaired -eq 0) {
        Write-JlSuccess "All $checked public key(s) on this machine match the platform."
    } else {
        Write-JlSuccess "$repaired of $checked public key(s) refreshed."
    }
}

function Invoke-JlFinalizeKeysetup {
    Write-JlStep "$($script:JL_OUR_LABEL): finalize joint keysetup"

    # Idempotence marker, per permission. When a new permission is created under
    # an existing complete joint key the crypto is already done locally, but the
    # finalKeys envelope still has to be POSTed against the NEW permission id.
    $marker = Join-Path $script:JL_WORKDIR "finalkeys_submitted_$($script:JULENNY_PERMISSION_ID)"
    if (Test-Path -LiteralPath $marker) {
        Write-JlInfo "Final keys already submitted for permission $($script:JULENNY_PERMISSION_ID)."
        Write-JlInfo "(Remove $marker and rerun if you need to re-submit.)"
        return
    }

    # A permission whose key setup is complete and which is missing no key has nothing to
    # finalize: the platform runs it on the keys the collaboration already holds. Skip
    # BEFORE requiring local files, which this machine may never have held. Twin of 03 in bash.
    #
    # Do not ask the upload-url route first and look at the state only when that is
    # refused. The route accepts a complete permission with no keys of its own, so on every
    # permission reusing a collaboration's keys this side would register keys nobody needed
    # and then tell its operator to wait for a partner who had nothing to do.
    # Complete WITH missing keys is the augmentation case: the rounds for the missing key
    # have just run, and this finalize registers it.
    $state = Get-JlKeysetupState
    if ($state -and (Test-JlHasProperty $state 'state') -and $state.state -eq 'complete' `
            -and @(Get-JlMissingEvalKeys).Count -eq 0) {
        Write-JlInfo "Keys are already complete for this permission; nothing to finalize."
        return
    }

    $needsSum   = Test-JlFunctionRequiresSumKeys
    $needsRelin = Test-JlFunctionRequiresRelinKeys

    # The KEYSETUP role decides which share is ours and which is the peer's, and which
    # message type the peer's sum share arrives under.
    #
    # The DATA role gives the same answer only while the two agree. On a permission
    # created in the other direction it would name our own share as the peer's and wait
    # forever for a message type the peer never sends.
    $iAmLead = ($script:JULENNY_ROLE -eq 'lead')
    if ($iAmLead) {
        $leadR2  = Join-Path $script:JL_KEYS_DIR 'lead-relin-r2.bin'
        $mainR2  = Join-Path $script:JL_PEER_DIR 'main-relin-r2.bin'
        $leadSum = Join-Path $script:JL_KEYS_DIR 'lead-sum-r1.bin'
        $mainSum = Join-Path $script:JL_PEER_DIR 'main-sum-r1.bin'
        $peerR2  = $mainR2
        $peerSum = $mainSum
        $mineR2  = $leadR2
        $mineSum = $leadSum
        $peerSumMessageType = 'sum-round1-continue'
    } else {
        $leadR2  = Join-Path $script:JL_PEER_DIR 'lead-relin-r2.bin'
        $mainR2  = Join-Path $script:JL_KEYS_DIR 'main-relin-r2.bin'
        $leadSum = Join-Path $script:JL_PEER_DIR 'lead-sum-r1.bin'
        $mainSum = Join-Path $script:JL_KEYS_DIR 'main-sum-r1.bin'
        $peerR2  = $leadR2
        $peerSum = $leadSum
        $mineR2  = $mainR2
        $mineSum = $mainSum
        $peerSumMessageType = 'sum-round1'
    }

    $combinedR1 = Join-Path $script:JL_KEYS_DIR 'combined-relin-r1.bin'
    # The round-2 intermediates are only needed to PRODUCE the final relin key. When a new
    # permission reuses an existing joint key, the final key is already on disk and the
    # combine below is skipped, so demanding the intermediates here refuses a case that
    # works perfectly well. Only insist on them when there is a combine still to do.
    $finalRelinPath = Join-Path $script:JL_KEYS_DIR 'final_relin_key.bin'
    if ($needsRelin -and -not (Test-JlFileReady $finalRelinPath)) {
        if (-not (Test-Path -LiteralPath $mineR2))     { Stop-JlWithError "Missing $mineR2. Did 02-keysetup-2.ps1 run?" }
        if (-not (Test-Path -LiteralPath $combinedR1)) { Stop-JlWithError "Missing $combinedR1. Did 02-keysetup-2.ps1 run?" }
    }
    # Same reasoning as the relin intermediates above: sum-round-1 is only needed to
    # PRODUCE the final sum key, so a reused joint key that already has it needs nothing.
    $finalSumPath = Join-Path $script:JL_KEYS_DIR 'final_sum_key.bin'
    if ($needsSum -and -not (Test-JlFileReady $finalSumPath) -and -not (Test-JlFileReady $mineSum)) {
        Stop-JlWithError "Missing $mineSum. Did 01-keysetup-1.ps1 run?"
    }

    # The joint pk lands in different places depending on the side and on which
    # steps ran; check both.
    $jointPk = ''
    foreach ($cand in @((Join-Path $script:JL_KEYS_DIR 'joint_public_key.bin'),
                        (Join-Path $script:JL_PEER_DIR 'joint-pk.bin'))) {
        if (Test-Path -LiteralPath $cand) { $jointPk = $cand; break }
    }
    # Normally the lead picks the joint pk up during bundle 2. An additive-only function
    # has no bundle 2, so fetch the peer's pk-share here instead: for the lead, the
    # consumer's pk-share IS the joint public key.
    if (-not $jointPk -and $iAmLead) {
        $cand = Join-Path $script:JL_PEER_DIR 'joint-pk.bin'
        Write-JlInfo "Fetching the joint public key from $($script:JL_PEER_LABEL)'s pk-share..."
        Wait-JlPeerShare 'pk-share'
        Save-JlPeerShare -MessageType 'pk-share' -OutPath $cand
        if (Test-Path -LiteralPath $cand) { $jointPk = $cand }
    }
    if (-not $jointPk) { Stop-JlWithError "Cannot find the joint public key on disk." }

    # -------- 1. Fetch the peer's round-2 (and sum) shares --------
    # Skip if already present: a reused-joint-key permission has no fresh peer
    # upload for THIS permission, but the original bytes are still correct.
    # The peer's round-2 share is ONLY an input to the combine below, and that combine is
    # skipped when the final key is already on disk. Waiting for a share we will never use
    # deadlocks a reused-joint-key permission whose peer-share cache happens to be empty:
    # the peer walks straight past its own (cached) wait and never re-publishes.
    if ($needsRelin -and -not (Test-JlFileReady $finalRelinPath)) {
        if (-not (Test-JlFileReady $peerR2)) {
            Write-JlInfo "Waiting for $($script:JL_PEER_LABEL)'s relin-round2 contribution..."
            Wait-JlPeerShare 'relin-round2'
            Save-JlPeerShare -MessageType 'relin-round2' -OutPath $peerR2
        } else {
            Write-JlInfo "Reusing existing peer share: $peerR2"
        }
    }
    if ($needsSum -and -not (Test-JlFileReady $finalSumPath)) {
        if (-not (Test-JlFileReady $peerSum)) {
            Write-JlInfo "Waiting for $($script:JL_PEER_LABEL)'s $peerSumMessageType contribution..."
            Wait-JlPeerShare $peerSumMessageType
            Save-JlPeerShare -MessageType $peerSumMessageType -OutPath $peerSum
        } else {
            Write-JlInfo "Reusing existing peer share: $peerSum"
        }
    }

    # -------- 2. Final combines (deterministic; identical on both sides) --------
    $finalRelin = Join-Path $script:JL_KEYS_DIR 'final_relin_key.bin'
    $finalSum   = Join-Path $script:JL_KEYS_DIR 'final_sum_key.bin'

    if ($needsRelin) {
        if (-not (Test-JlFileReady $finalRelin)) {
            Write-JlInfo "Combining round-2 relin shares -> final relin key..."
            Invoke-JlCli @(
                'crypto', 'relin-combine',
                '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
                '--round', '2',
                '--share-a',     $leadR2,
                '--share-b',     $mainR2,
                '--combined-r1', $combinedR1,
                '--output',      $finalRelin
            )
            Write-JlSuccess "Final relin key: $finalRelin ($((Get-Item -LiteralPath $finalRelin).Length) bytes)"
        } else {
            Write-JlInfo "Reusing existing final relin key: $finalRelin"
        }
    } else {
        Write-JlInfo "Function does not require a relinearization key; no relin combine."
    }

    if ($needsSum) {
        if (-not (Test-JlFileReady $finalSum)) {
            Write-JlInfo "Combining sum-round-1 shares -> final sum key..."
            Invoke-JlCli @(
                'crypto', 'sum-combine',
                '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
                '--share-a',  $leadSum,
                '--share-b',  $mainSum,
                '--joint-pk', $jointPk,
                '--output',   $finalSum
            )
            Write-JlSuccess "Final sum key: $finalSum ($((Get-Item -LiteralPath $finalSum).Length) bytes)"
        } else {
            Write-JlInfo "Reusing existing final sum key: $finalSum"
        }
    }

    Write-JlInfo "Joint public key: $jointPk ($((Get-Item -LiteralPath $jointPk).Length) bytes)"

    # -------- 3. Hashes (the cross-party byte-equality check) --------
    $jointPkSha = Get-JlSha256 $jointPk
    $relinSha   = ''
    if ($needsRelin) { $relinSha = Get-JlSha256 $finalRelin }
    $sumSha     = ''
    if ($needsSum) { $sumSha = Get-JlSha256 $finalSum }

    Write-JlInfo "Hashes computed."
    Write-JlInfo "  joint_public_key: $jointPkSha"
    if ($needsRelin) { Write-JlInfo "  joint_relin_key:  $relinSha" }
    if ($needsSum) { Write-JlInfo "  eval_sum_key:     $sumSha" }

    # -------- 4. Upload URLs, then PUT each blob --------
    Write-JlInfo "Requesting upload URLs..."
    $jpkTarget = Request-JlFinalKeyUploadUrl 'joint_public_key' -Path $jointPk -Sha256Hex $jointPkSha
    $relTarget = $null
    if ($needsRelin) { $relTarget = Request-JlFinalKeyUploadUrl 'joint_relin_key' -Path $finalRelin -Sha256Hex $relinSha }
    $sumTarget = $null
    if ($needsSum) { $sumTarget = Request-JlFinalKeyUploadUrl 'eval_sum_key' -Path $finalSum -Sha256Hex $sumSha }

    Write-JlInfo "Uploading the final keys (skipping any this collaboration already holds)..."
    if ($jpkTarget.UploadUrl) {
        Send-JlBlobToStorage -Url $jpkTarget.UploadUrl -Path $jointPk
        Write-JlSuccess "  joint_public_key -> $($jpkTarget.ObjectKey)"
    } else {
        Write-JlInfo "  joint_public_key already held by this collaboration; not uploaded again."
    }
    if ($needsRelin) {
        if ($relTarget.UploadUrl) {
            Send-JlBlobToStorage -Url $relTarget.UploadUrl -Path $finalRelin
            Write-JlSuccess "  joint_relin_key  -> $($relTarget.ObjectKey)"
        } else {
            Write-JlInfo "  joint_relin_key already held by this collaboration; not uploaded again."
        }
    }
    if ($needsSum) {
        if ($sumTarget.UploadUrl) {
            Send-JlBlobToStorage -Url $sumTarget.UploadUrl -Path $finalSum
            Write-JlSuccess "  eval_sum_key     -> $($sumTarget.ObjectKey)"
        } else {
            Write-JlInfo "  eval_sum_key already held by this collaboration; not uploaded again."
        }
    }

    # -------- 5. Build the to-sign JSON --------
    # Ordered dictionaries throughout: this document gets signed, so its shape
    # should not depend on hashtable enumeration order. The sum entry comes
    # first when present, matching the bash version.
    $toSign    = Join-Path $script:JL_ENV_DIR 'final-keys-to-sign.json'
    $signedOut = Join-Path $script:JL_ENV_DIR 'final-keys-signed.json'
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

    $keys = @()
    if ($needsSum) {
        $keys += [ordered]@{ keyType = 'eval_sum_key'; objectKey = $sumTarget.ObjectKey; sha256Hex = $sumSha }
    }
    $keys += [ordered]@{ keyType = 'joint_public_key'; objectKey = $jpkTarget.ObjectKey; sha256Hex = $jointPkSha }
    if ($needsRelin) {
        $keys += [ordered]@{ keyType = 'joint_relin_key';  objectKey = $relTarget.ObjectKey; sha256Hex = $relinSha }
    }

    $doc = [ordered]@{
        keys         = $keys
        permissionId = $script:JULENNY_PERMISSION_ID
        timestamp    = $timestamp
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($toSign, (ConvertTo-Json $doc -Depth 10), $utf8NoBom)
    Write-JlSuccess "To-sign JSON: $toSign"

    # -------- 6. Sign it offline --------
    Write-JlInfo "Signing the envelope (offline)..."
    Invoke-JlCli @(
        'crypto', 'wrap-final-keys-envelope',
        '--to-sign',    $toSign,
        '--secret-key', $script:JULENNY_SIGNING_SECRET,
        '--output',     $signedOut
    )
    Write-JlSuccess "Signed envelope: $signedOut"

    # -------- 7. POST it --------
    Write-JlInfo "POSTing signed envelope to /keysetup/final-keys..."
    $resp = $null
    try {
        $resp = Invoke-RestMethod -Method POST `
            -Uri "$($script:JULENNY_API_BASE)/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/keysetup/final-keys" `
            -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY } `
            -InFile $signedOut -ContentType 'application/json' -ErrorAction Stop
    } catch {
        Stop-JlWithError "Submission failed: $($_.Exception.Message)"
    }

    # -------- 8. Report --------
    $state = ''
    if ($resp) {
        # grantState is what the API returns today; the other two are older names.
        # Matching none of them would fall through to the "unexpected state"
        # branch, which skips the completion marker and stalls a run whose
        # submission had actually succeeded.
        foreach ($field in 'grantState', 'permissionState', 'state') {
            if ((Test-JlHasProperty $resp $field)) { $state = $resp.$field; break }
        }
    }
    $msg = ''
    if ($resp -and ((Test-JlHasProperty $resp 'message'))) { $msg = $resp.message }

    Write-Host ""
    switch -Regex ($state) {
        '^(active|complete)$' {
            Write-JlSuccess "Keysetup is COMPLETE. Permission is active."
            if ($msg) { Write-JlSuccess "  Server: $msg" }
            New-Item -ItemType File -Path $marker -Force | Out-Null
            Write-Host ""
            Write-JlInfo "Next step (on this machine): 04-encrypt.ps1"
        }
        '^(awaiting-peer-submission|awaiting-finalization)$' {
            Write-JlInfo "Your submission is in. Waiting for $($script:JL_PEER_LABEL) to run their finalize."
            if ($msg) { Write-JlInfo "  Server: $msg" }
            New-Item -ItemType File -Path $marker -Force | Out-Null
            Write-Host ""
            Write-JlInfo "Tell $($script:JL_PEER_LABEL) to run 03-finalize-keysetup on their machine."
        }
        default {
            Write-JlWarn "Unexpected response state: '$state'"
            Write-Host ($resp | ConvertTo-Json -Depth 10)
        }
    }
}

# ============================================================================
# Result-visibility flows: releaser and viewer
# ============================================================================
# These do the threshold-decrypt work. Which one this side runs depends on
# resultVisibility (see Test-JlAmViewer / Test-JlAmReleaser):
#
#   releaser  polls for an awaiting-release execution, downloads the encrypted
#             result, produces this side's partial decryption using its keysetup
#             role (lead or main), signs it and uploads it. Never sees plaintext.
#
#   viewer    polls for a released execution, downloads the encrypted result and
#             the peer's partial, produces its own partial, combines both, and
#             renders the answer per the function-def's output.layout.
#
# Same code on both sides; the only side-specific piece is the path to the local
# FHE secret share, passed in (the owner and consumer filenames differ).

function Get-JlExecutionsInState {
    param([Parameter(Mandatory = $true)][string] $State)
    $resp = Invoke-JlApi GET "/api/fhe-permissions/$($script:JULENNY_PERMISSION_ID)/executions?state=$State" -AllowFailure
    if ($null -eq $resp) { return @() }
    if (-not ((Test-JlHasProperty $resp 'executions'))) { return @() }
    return @($resp.executions)
}

function Invoke-JlReleaserFlow {
    param([Parameter(Mandatory = $true)][string] $MySecret)

    if (-not (Test-Path -LiteralPath $MySecret)) {
        Stop-JlWithError "Missing FHE secret share at $MySecret. Did keysetup complete on this machine?"
    }

    Write-JlStep "Releaser flow: partial-decrypt and upload (resultVisibility: $(Get-JlResultVisibility))"

    # There can be MORE THAN ONE awaiting-release execution: an older one whose
    # result is unusable cannot be released and sits in the queue until the
    # platform cancels it. Try every one and skip failures, so a stuck execution
    # does not block releasing the current cycle's run.
    Start-JlWait "Polling for awaiting-release executions on permission $($script:JULENNY_PERMISSION_ID)..."
    # What the queue looks like is said once, and again only when it changes. The line
    # above already says there is nothing yet.
    $noneNote = 'No awaiting-release execution yet.'
    $lastNote = $noneNote
    $skip = @{}
    $released = 0
    $failed = 0

    $leadFlag = @()
    if ($script:JULENNY_ROLE -eq 'lead') { $leadFlag = @('--lead') }

    while ($true) {
        $execIds = @(Get-JlExecutionsInState 'awaiting-release' | ForEach-Object { $_.id } | Where-Object { $_ })
        $pending = @($execIds | Where-Object { -not $skip.ContainsKey($_) })

        if ($pending.Count -gt 0) {
            Complete-JlWait
            Write-JlInfo "Attempting $($pending.Count) awaiting-release execution(s)..."
            foreach ($execId in $pending) {
                Write-Host ""
                Write-JlInfo "Releasing execution $execId..."
                $resultBin  = Join-Path $script:JL_KEYS_DIR "result-$execId.bin"
                $partialBin = Join-Path $script:JL_KEYS_DIR "releaser-partial-$execId.bin"
                $sigBin     = Join-Path $script:JL_KEYS_DIR "releaser-partial-$execId.sig"

                # Download the encrypted result.
                $ok = $true
                try {
                    Invoke-WebRequest -Uri "$($script:JULENNY_API_BASE)/api/executions/$execId/result" `
                        -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY } `
                        -OutFile $resultBin -UseBasicParsing -ErrorAction Stop | Out-Null
                } catch { $ok = $false }
                if ((-not $ok) -or (-not (Test-Path -LiteralPath $resultBin)) -or ((Get-Item -LiteralPath $resultBin).Length -le 0)) {
                    Write-JlWarn "Could not download the result for $execId. Skipping it."
                    Remove-Item -LiteralPath $resultBin -Force -ErrorAction SilentlyContinue
                    $skip[$execId] = $true
                    $failed++
                    continue
                }
                Write-JlSuccess "Encrypted result: $resultBin ($((Get-Item -LiteralPath $resultBin).Length) bytes)"

                # Partial-decrypt with our keysetup role. JULENNY_ROLE is fixed at
                # keysetup time and is independent of resultVisibility. A result
                # produced under a foreign crypto context aborts the CLI; that is
                # per-execution, not fatal, so skip and carry on.
                Write-JlInfo "Producing partial decryption (keysetup role: $($script:JULENNY_ROLE))..."
                $cliArgs = @(
                    'crypto', 'partial-decrypt',
                    '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
                    '--input',        $resultBin,
                    '--secret-key',   $MySecret,
                    '--output',       $partialBin
                ) + $leadFlag
                if (-not (Invoke-JlCliAllowFail $cliArgs)) {
                    Write-JlWarn "partial-decrypt FAILED for execution $execId (see above)."
                    Write-JlWarn "  Skipping it. It stays awaiting-release; ask the platform side to"
                    Write-JlWarn "  cancel/fail it if its result is known to be unusable."
                    $skip[$execId] = $true
                    $failed++
                    continue
                }
                Write-JlSuccess "Partial decrypt: $partialBin ($((Get-Item -LiteralPath $partialBin).Length) bytes)"

                # Sign the partial bytes.
                Write-JlInfo "Signing the partial decrypt with the registered signing key..."
                Invoke-JlCli @(
                    'crypto', 'sign',
                    '--input',      $partialBin,
                    '--secret-key', $script:JULENNY_SIGNING_SECRET,
                    '--output',     $sigBin
                )
                $sigHex = Get-JlFileHex $sigBin
                if ($sigHex.Length -ne 128) {
                    Stop-JlWithError "Signature is $($sigHex.Length) hex chars, expected 128."
                }

                # Upload as multipart, with the signature in a header.
                Write-JlInfo "Uploading partial decrypt to platform..."
                $boundary = [System.Guid]::NewGuid().ToString()
                $body = New-JlMultipartBody -FilePath $partialBin -Boundary $boundary -Fields @{}
                $state = ''
                try {
                    $resp = Invoke-JlMultipartPost `
                        -Uri "$($script:JULENNY_API_BASE)/api/executions/$execId/partial-decrypt" `
                        -Body $body -Boundary $boundary `
                        -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY; 'x-jl-signature' = $sigHex }
                    if ($resp -and ((Test-JlHasProperty $resp 'state'))) { $state = $resp.state }
                } catch {
                    Write-JlWarn "Upload failed for ${execId}: $($_.Exception.Message)"
                }

                if ($state -eq 'released') {
                    Write-JlSuccess "Released. Execution state: $state."
                    $released++
                } else {
                    Write-JlWarn "Upload may have failed for $execId (state: '$state')."
                    $skip[$execId] = $true
                    $failed++
                }
            }
            if ($released -gt 0) { break }
            # Every pending execution failed and is now skipped. Keep polling for
            # a NEW one rather than giving up.
        }

        if ($execIds.Count -gt 0) {
            $note = "Only unreleasable execution(s) in the queue [$($execIds -join ' ')]; waiting for a new one."
        } else {
            $note = $noneNote
        }
        if ($note -ne $lastNote) {
            Complete-JlWait
            Write-JlInfo $note
            $lastNote = $note
        }

        Write-JlWaitDot
        Start-Sleep -Seconds 15
    }

    Write-Host ""
    Write-JlSuccess "Released $released execution(s)."
    if ($failed -gt 0) {
        Write-JlWarn "$failed execution(s) could NOT be released and remain awaiting-release"
        Write-JlWarn "  until the platform cancels them."
    }

    Write-Host ""
    Write-JlInfo "Next step:"
    Write-Host "  The viewer side can now run their decrypt script to combine partials and"
    Write-Host "  reveal the plaintext answer."
}

# Downloads a URL to a file and returns the HTTP status, without throwing, so
# the caller can tell 403 (not released yet) from a real failure.
function Save-JlExecutionFile {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $OutFile
    )
    try {
        $r = Invoke-WebRequest -Uri "$($script:JULENNY_API_BASE)$Path" `
                -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY } `
                -OutFile $OutFile -UseBasicParsing -PassThru -ErrorAction Stop
        return [int] $r.StatusCode
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int] $_.Exception.Response.StatusCode }
        return $code
    }
}

# Slot indices of the meaningful values, numerically sorted.
#
# The field name depends on the scheme. The whole-number path (BFV) writes
# nonZeroValues; the decimal path (CKKS) writes significantValues, because CKKS
# leaves every empty slot at about 1e-14 and "non-zero" would mean all of them.
# Reading only nonZeroValues would make every CKKS function look like it returned
# nothing, whatever it had actually computed.
function Get-JlResultSlotMap {
    param([Parameter(Mandatory = $true)] $CombineJson)
    foreach ($field in 'significantValues', 'nonZeroValues') {
        if (((Test-JlHasProperty $CombineJson $field)) -and
            ($null -ne $CombineJson.$field)) { return $CombineJson.$field }
    }
    return $null
}

function Get-JlNonZeroSlots {
    param([Parameter(Mandatory = $true)] $CombineJson)
    $map = Get-JlResultSlotMap $CombineJson
    if ($null -eq $map) { return @() }
    # An EMPTY map is the legitimate answer 0: no slot matched. Enumerating .Name on a
    # zero-property collection is a terminating error under Set-StrictMode 2.0 (see the
    # note on Test-JlHasProperty), so a correct zero would crash the viewer here. bash
    # has no such trap.
    $names = @()
    foreach ($pr in $map.PSObject.Properties) { $names += $pr.Name }
    if ($names.Count -eq 0) { return @() }
    return @($names | Sort-Object { [int] $_ })
}

function Invoke-JlViewerFlow {
    param([Parameter(Mandatory = $true)][string] $MySecret)

    if (-not (Test-Path -LiteralPath $MySecret)) {
        Stop-JlWithError "Missing FHE secret share at $MySecret. Did keysetup complete on this machine?"
    }

    Write-JlStep "Viewer flow: combine partials and reveal the plaintext (resultVisibility: $(Get-JlResultVisibility))"

    # If THIS machine just triggered an execution, 05-run-query persisted its id.
    # Wait for that specific execution rather than offering older released ones:
    # decrypting a stale execution is an easy mistake to make.
    $lastExecFile = Get-JlExecMarkerPath
    $wantExec = ''
    if (Test-Path -LiteralPath $lastExecFile) {
        $wantExec = ([System.IO.File]::ReadAllText($lastExecFile)).Trim()
    }

    # Belt and braces: a marker can still go stale within one permission when a cycle
    # aborts. The execution document names its own permission, so check rather than trust.
    if ($wantExec) {
        $markDoc = Invoke-JlApi GET "/api/executions/$wantExec" -AllowFailure
        if ($null -ne $markDoc -and (Test-JlHasProperty $markDoc 'permissionId') `
                -and $markDoc.permissionId -ne $script:JULENNY_PERMISSION_ID) {
            Write-JlWarn "Ignoring a cycle marker for execution $wantExec; it belongs to permission $($markDoc.permissionId), not this one."
            Remove-Item -LiteralPath $lastExecFile -Force -ErrorAction SilentlyContinue
            $wantExec = ''
        }
    }

    $execId = ''
    $execWhen = ''
    $released = @()
    # The execution's state, or the empty queue, is said once and again only when it
    # changes. Without a marker, the line below already says the queue is empty.
    $noneNote = 'No released execution yet.'
    $note = ''
    $lastNote = ''

    if ($wantExec) {
        Start-JlWait "Waiting for this cycle's execution ($wantExec) to be released..."
    } else {
        Start-JlWait "Polling for released executions on permission $($script:JULENNY_PERMISSION_ID)..."
        $lastNote = $noneNote
    }

    while ($true) {
        if ($wantExec) {
            $doc = Invoke-JlApi GET "/api/executions/$wantExec" -AllowFailure
            $state = 'unknown'
            if ($doc -and ((Test-JlHasProperty $doc 'state'))) { $state = $doc.state }

            if ($state -eq 'released') {
                $execId = $wantExec
                $execWhen = 'unknown date'
                if ((Test-JlHasProperty $doc 'releasedAt') -and $doc.releasedAt) { $execWhen = $doc.releasedAt }
                elseif ((Test-JlHasProperty $doc 'triggeredAt') -and $doc.triggeredAt) { $execWhen = $doc.triggeredAt }
                Remove-Item -LiteralPath $lastExecFile -Force -ErrorAction SilentlyContinue
                Complete-JlWait
                Write-JlSuccess "This cycle's execution is released: $execId ($execWhen)"
                break
            } elseif ($state -eq 'failed') {
                Complete-JlWait
                Write-JlWarn "Execution $wantExec failed; falling back to the released-executions picker."
                Remove-Item -LiteralPath $lastExecFile -Force -ErrorAction SilentlyContinue
                $wantExec = ''
                continue
            } else {
                $note = "Execution $wantExec is '$state', waiting for release."
            }
        } else {
            $released = @(Get-JlExecutionsInState 'released')
            if ($released.Count -gt 0) {
                Complete-JlWait
                break
            }
            $note = $noneNote
        }
        if ($note -ne $lastNote) {
            Complete-JlWait
            Write-JlInfo $note
            $lastNote = $note
        }

        Write-JlWaitDot
        Start-Sleep -Seconds 15
    }

    if (-not $execId) {
        while ($true) {
            # Which of these has this machine already revealed? A run that asked for a NEW
            # cycle must not be offered the previous one: in a test transcript a replayed
            # answer is indistinguishable from a fresh pass. When exactly one is still
            # unrevealed here, that is unambiguously the one wanted; take it.
            $unrevealed = @($released | Where-Object {
                -not (Test-Path -LiteralPath (Join-Path $script:JL_KEYS_DIR "my-partial-$($_.id).bin"))
            })
            if ($released.Count -gt 1 -and $unrevealed.Count -eq 1) {
                $execId = $unrevealed[0].id
                $execWhen = 'unknown date'
                if ((Test-JlHasProperty $unrevealed[0] 'releasedAt') -and $unrevealed[0].releasedAt) { $execWhen = $unrevealed[0].releasedAt }
                Write-JlSuccess "Only one released execution has not been revealed here: $execId ($execWhen)"
                Write-JlInfo "  ($($released.Count - 1) other released execution(s) were already decrypted on this machine.)"
                break
            }
            if ($released.Count -eq 1) {
                $execId = $released[0].id
                $execWhen = 'unknown date'
                if ((Test-JlHasProperty $released[0] 'releasedAt') -and $released[0].releasedAt) { $execWhen = $released[0].releasedAt }
                Write-JlSuccess "Single released execution: $execId ($execWhen)"
                break
            }
            Write-JlInfo "Found $($released.Count) released executions (newest first):"
            for ($i = 0; $i -lt $released.Count; $i++) {
                $when = 'unknown date'
                if ((Test-JlHasProperty $released[$i] 'releasedAt') -and $released[$i].releasedAt) { $when = $released[$i].releasedAt }
                # Mark the ones already revealed here, so a stale pick is a deliberate one.
                $mark = ''
                if (Test-Path -LiteralPath (Join-Path $script:JL_KEYS_DIR "my-partial-$($released[$i].id).bin")) {
                    $mark = '  [already revealed here]'
                }
                Write-Host ("  {0}) {1}  ({2}){3}" -f ($i + 1), $released[$i].id, $when, $mark)
            }
            $choice = Read-JlValue "Pick an execution (1-$($released.Count), or r to refresh)" '1'
            if ($choice -match '^[Rr]$') {
                Write-JlInfo "Refreshing the released-executions list..."
                $released = @(Get-JlExecutionsInState 'released')
                continue
            }
            $n = 0
            if (-not [int]::TryParse($choice, [ref] $n) -or $n -lt 1 -or $n -gt $released.Count) {
                Write-JlWarn "Invalid choice: $choice (must be between 1 and $($released.Count), or r). Try again."
                continue
            }
            $execId = $released[$n - 1].id
            $execWhen = 'unknown date'
            if ((Test-JlHasProperty $released[$n - 1] 'releasedAt') -and $released[$n - 1].releasedAt) { $execWhen = $released[$n - 1].releasedAt }
            Write-JlSuccess "Selected: $execId ($execWhen)"
            break
        }
    }

    $resultBin      = Join-Path $script:JL_KEYS_DIR "result-$execId.bin"
    $peerPartialBin = Join-Path $script:JL_KEYS_DIR "peer-partial-$execId.bin"
    $myPartialBin   = Join-Path $script:JL_KEYS_DIR "my-partial-$execId.bin"

    Write-JlInfo "Downloading encrypted result from platform..."
    $code = Save-JlExecutionFile "/api/executions/$execId/result" $resultBin
    if ($code -eq 403) {
        Remove-Item -LiteralPath $resultBin -Force -ErrorAction SilentlyContinue
        Stop-JlWithError "Platform says the result isn't released yet. Has the releaser side run their script?"
    } elseif ($code -ne 200) {
        Remove-Item -LiteralPath $resultBin -Force -ErrorAction SilentlyContinue
        Stop-JlWithError "Platform returned HTTP $code when downloading the result. Cannot proceed."
    }
    if ((Get-Item -LiteralPath $resultBin).Length -le 0) { Stop-JlWithError "Result file is empty." }
    Write-JlSuccess "Encrypted result: $resultBin ($((Get-Item -LiteralPath $resultBin).Length) bytes)"

    Write-JlInfo "Downloading peer's partial decrypt..."
    $code = Save-JlExecutionFile "/api/executions/$execId/partial" $peerPartialBin
    if ($code -ne 200) {
        Remove-Item -LiteralPath $peerPartialBin -Force -ErrorAction SilentlyContinue
        Stop-JlWithError "Platform returned HTTP $code for the peer's partial. Releaser may not have uploaded yet."
    }
    if ((Get-Item -LiteralPath $peerPartialBin).Length -le 0) { Stop-JlWithError "Peer's partial is empty." }
    Write-JlSuccess "Peer's partial: $peerPartialBin ($((Get-Item -LiteralPath $peerPartialBin).Length) bytes)"

    Write-JlInfo "Producing this side's local partial decryption (keysetup role: $($script:JULENNY_ROLE))..."
    $leadFlag = @()
    if ($script:JULENNY_ROLE -eq 'lead') { $leadFlag = @('--lead') }
    Invoke-JlCli (@(
        'crypto', 'partial-decrypt',
        '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
        '--input',        $resultBin,
        '--secret-key',   $MySecret,
        '--output',       $myPartialBin
    ) + $leadFlag)
    Write-JlSuccess "Our partial: $myPartialBin"

    # ---- combine and render, driven by the function-def's output.layout ----
    $functionDefPath = Join-Path $script:JL_WORKDIR 'function-def.json'
    $def = Get-JlFunctionDefObject $functionDefPath

    $outputLayout = 'scalar'
    if ($def -and ((Test-JlHasProperty $def 'output')) -and $def.output -and
        ((Test-JlHasProperty $def.output 'layout')) -and $def.output.layout) {
        $outputLayout = $def.output.layout
    }

    $weightInputs = 0
    if ($def -and ((Test-JlHasProperty $def 'inputs')) -and $def.inputs) {
        $weightInputs = @($def.inputs | Where-Object { $_.schema -eq 'weight-vector' }).Count
    }

    Write-JlStep "Decrypting the answer (combining both partials)..."

    # Weight-vector functions (federated-average) produce REAL-valued slots.
    # Integer rounding would destroy them, so combine with --real and skip the
    # indicator-style analysis entirely.
    if ($weightInputs -gt 0) {
        $nSlots = 0
        # Test-Path on the variable, not the value: JULENNY_SHOW_SLOTS is an optional
        # override that is usually never set, and reading an unset script-scope variable
        # under strict mode is a terminating error - which would kill the viewer AFTER the
        # answer had been decrypted. bash uses a ${JULENNY_SHOW_SLOTS:-} default.
        if ((Test-Path 'variable:script:JULENNY_SHOW_SLOTS') -and $script:JULENNY_SHOW_SLOTS) {
            $nSlots = [int] $script:JULENNY_SHOW_SLOTS
        }
        if ($nSlots -le 0 -and $script:JULENNY_INPUT_CSV -and (Test-Path -LiteralPath $script:JULENNY_INPUT_CSV)) {
            $nSlots = @([System.IO.File]::ReadAllLines($script:JULENNY_INPUT_CSV)).Count
        }
        if ($nSlots -le 0) { $nSlots = 16 }

        # -PassThru, then print: Invoke-JlCli captures and discards output otherwise, so
        # "shown above" showed nothing. See the packed-real-vector branch below.
        $vecDump = Invoke-JlCli -PassThru @(
            'crypto', 'combine',
            '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
            '--partials',     $peerPartialBin, $myPartialBin,
            '--real', '--show-slots', "$nSlots"
        )
        if ($vecDump) { Write-Host $vecDump }
        Write-Host ""
        Write-JlSuccess "Decryption complete. The combined (averaged) vector is shown above."
        Write-Host ""
        Write-JlInfo "Showing the first $nSlots slots. To see more: re-run 'julenny-toolkit crypto combine'"
        Write-JlInfo "with a larger --show-slots, or set JULENNY_SHOW_SLOTS and re-run this script."
        return
    }

    # Large-dataset count: G partial sums repeated across the slots, not an itemized vector,
    # although its output layout is packed-int-vector. Only the total is shown.
    if ($def -and ((Test-JlHasProperty $def 'slug')) -and $def.slug -eq 'joint-record-overlap-large-count') {
        Invoke-JlPsiCombineCount -PeerPartial $peerPartialBin -MyPartial $myPartialBin
        return
    }
    # Large-dataset itemized: the matching rows of this party's own CSV.
    if ($def -and ((Test-JlHasProperty $def 'slug')) -and $def.slug -eq 'joint-record-overlap-large-itemized') {
        Invoke-JlPsiResolveItemized -PeerPartial $peerPartialBin -MyPartial $myPartialBin `
            -Def $def -FunctionDefPath $functionDefPath -ExecId $execId
        return
    }

    $combineRaw = Invoke-JlCli @(
        'crypto', 'combine',
        '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
        '--partials',     $peerPartialBin, $myPartialBin,
        '--non-zero', '--json'
    ) -PassThru
    $combine = $combineRaw | ConvertFrom-Json

    $nonZero    = [int] $combine.nonZeroSlots
    $totalSlots = [int] $combine.totalSlots
    Write-JlInfo "Combined plaintext: $nonZero non-zero slot(s) out of $totalSlots."
    Write-JlInfo "Function output layout: $outputLayout"

    switch -Regex ($outputLayout) {

        '^(scalar|scalar-int)$' {
            $answer = ''
            if ((Test-JlHasProperty $combine 'answer')) { $answer = $combine.answer }
            Write-Host ""
            if (-not [string]::IsNullOrWhiteSpace("$answer")) {
                Write-JlSuccess "Answer: $answer"
            } else {
                Write-JlWarn "Output is declared '$outputLayout' but combine didn't report a uniform answer."
                Write-JlWarn "Raw non-zero slot positions and values:"
                foreach ($s in (Get-JlNonZeroSlots $combine)) {
                    Write-Host ("    [{0}] = {1}" -f $s, (Get-JlResultSlotMap $combine).$s)
                }
            }
        }

        '^packed-real-vector$' {
            # Real-valued score vector (decision-tree per-class scores). Show the
            # slot values; the predicted class is the argmax. NOT an indicator
            # vector, so do not resolve slots against a dataset.
            $nShow = 8
            if ((Test-Path 'variable:script:JULENNY_SHOW_SLOTS') -and $script:JULENNY_SHOW_SLOTS) {
                $nShow = [int] $script:JULENNY_SHOW_SLOTS
            }
            Write-Host ""
            # -PassThru, then print. Invoke-JlCli CAPTURES the CLI output and discards it
            # unless asked for it, so the slot values were computed and thrown away: the
            # viewer printed a blank gap where the answer should be, while bash - which
            # runs the CLI directly - showed the vector. The whole point of the itemized
            # variant is seeing WHICH slots fired, so losing this loses the feature.
            $slotDump = Invoke-JlCli -PassThru @(
                'crypto', 'combine',
                '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
                '--partials',     $peerPartialBin, $myPartialBin,
                '--real', '--show-slots', "$nShow"
            )
            if ($slotDump) { Write-Host $slotDump }
            Write-Host ""
            Write-JlSuccess "Decryption complete. The real-valued result vector is shown above (predicted class = argmax)."
        }

        '^(packed-int-vector|indicator-hash)$' {
            if ($script:JULENNY_OUR_SIDE -eq 'data-owner') { $myRole = 'dataOwner' } else { $myRole = 'queryAnalyst' }

            $inputName = ''
            if ($def -and $def.inputs) {
                $mine = @($def.inputs | Where-Object {
                    $_.role -eq $myRole -and -not ("$($_.encoding)").StartsWith('plaintext')
                })
                if ($mine.Count -gt 0) { $inputName = $mine[0].name }
            }
            if (-not $inputName -and $script:JULENNY_INPUT_NAME) { $inputName = $script:JULENNY_INPUT_NAME }

            $pairInput = ''
            if ($def -and $def.inputs) {
                $pairs = @($def.inputs | Where-Object { "$($_.layout)" -eq 'pair-list' })
                if ($pairs.Count -gt 0) { $pairInput = $pairs[0].name }
            }

            $isBinaryIndicator = $false
            if ($def -and $def.inputs -and $inputName) {
                $isBinaryIndicator = @($def.inputs | Where-Object {
                    $_.name -eq $inputName -and $_.schema -eq 'binary-indicator'
                }).Count -gt 0
            }

            if ($pairInput) {
                # Rule-pair functions: the output slot index is the ROW NUMBER in
                # the pair-list input (0-based, blank lines skipped). Hash-based
                # resolve-indicator does not apply; print the matched rows.
                Write-Host ""
                if ($nonZero -eq 0) {
                    Write-JlSuccess "Answer: 0 matches. (No rule pair was satisfied by both sides.)"
                } else {
                    $pairFile = ''
                    $mapFile = Join-Path $script:JL_WORKDIR 'my_plaintext_paths.json'
                    if (Test-Path -LiteralPath $mapFile) {
                        $map = Get-Content -LiteralPath $mapFile -Raw | ConvertFrom-Json
                        if ((Test-JlHasProperty $map $pairInput)) { $pairFile = $map.$pairInput.path }
                    }
                    if (-not $pairFile -or -not (Test-Path -LiteralPath $pairFile)) {
                        $pairFile = Select-JlDataFile "File with the '$pairInput' rows used for this run"
                    }
                    Write-JlInfo "Pair list: $pairFile"
                    $rows = @([System.IO.File]::ReadAllLines($pairFile) | Where-Object { $_.Trim() -ne '' })
                    Write-JlSuccess "Matched rule pairs (satisfied by BOTH sides):"
                    foreach ($s in (Get-JlNonZeroSlots $combine)) {
                        $idx = [int] $s
                        if ($idx -lt $rows.Count) {
                            Write-Host ("    pair {0}: {1}" -f $idx, $rows[$idx])
                        } else {
                            Write-JlWarn ("    pair {0}: index beyond the pair list ({1} rows) - wrong file?" -f $idx, $rows.Count)
                        }
                    }
                }
            } elseif ($isBinaryIndicator) {
                # negotiation-matrix family: slots are GRID POSITIONS in the
                # agreed term grid, not hash buckets, so resolve-indicator does
                # not apply. Print positions directly.
                Write-Host ""
                if ($nonZero -eq 0) {
                    Write-JlSuccess "Answer: 0 matches. (No grid position was accepted by both sides.)"
                } else {
                    Write-JlSuccess "Both sides accepted these grid positions:"
                    foreach ($s in (Get-JlNonZeroSlots $combine)) {
                        Write-Host ("    position {0}  (slot value {1})" -f $s, (Get-JlResultSlotMap $combine).$s)
                    }
                    Write-JlInfo "Map positions back to contract terms with your grid file (comment lines excluded)."
                }
            } elseif ($nonZero -eq 0) {
                Write-Host ""
                Write-JlSuccess "Answer: 0 matches.  (No slots overlapped; the two datasets are disjoint.)"
            } elseif ($null -eq $def) {
                Write-JlWarn "No function-def at $functionDefPath; cannot resolve indicator slots."
                foreach ($s in (Get-JlNonZeroSlots $combine)) {
                    Write-Host ("    [{0}] = {1}" -f $s, (Get-JlResultSlotMap $combine).$s)
                }
            } elseif (-not $inputName) {
                Write-JlWarn "Could not determine this side's indicator input from the function-def."
                Write-JlWarn "Set JULENNY_INPUT_NAME to your indicator input and re-run to resolve names."
                foreach ($s in (Get-JlNonZeroSlots $combine)) {
                    Write-Host ("    [{0}] = {1}" -f $s, (Get-JlResultSlotMap $combine).$s)
                }
            } else {
                # Resolve hash-bucket positions back to record names against THIS
                # side's own dataset CSV.
                $execDoc = Invoke-JlApi GET "/api/executions/$execId" -AllowFailure

                # /execute maps inputDatasetIds positionally to the function-def's
                # .inputs[] order, so the dataset behind OUR indicator input sits
                # at that input's index. Scanning for "any dataset of ours" picked
                # the wrong one when this side owned several inputs.
                $names = @($def.inputs | ForEach-Object { $_.name })
                $inputIdx = [Array]::IndexOf($names, $inputName)
                $myDsetId = ''
                if ($inputIdx -ge 0 -and $execDoc -and ((Test-JlHasProperty $execDoc 'inputDatasetIds'))) {
                    $ids = @($execDoc.inputDatasetIds)
                    if ($inputIdx -lt $ids.Count) { $myDsetId = $ids[$inputIdx] }
                }

                $myDsetName = ''
                if ($myDsetId) {
                    $mine = @(Get-JlMyDatasetsInProject | Where-Object { $_.id -eq $myDsetId })
                    if ($mine.Count -gt 0) { $myDsetName = $mine[0].name }
                    Write-JlInfo "Your dataset for this execution: '$myDsetName' ($myDsetId)"
                }

                $csvMapFile = Join-Path $script:JL_ROOT 'dataset_csv_map.json'
                $inputCsv = ''
                if ($myDsetId -and (Test-Path -LiteralPath $csvMapFile)) {
                    $csvMap = Get-Content -LiteralPath $csvMapFile -Raw | ConvertFrom-Json
                    if ((Test-JlHasProperty $csvMap $myDsetId)) { $inputCsv = $csvMap.$myDsetId }
                }

                # The connector writes a BARE NAME here (it addresses files relative to the
                # workdir root), bash writes an absolute path. Both surfaces share this one
                # map by design, so resolve a relative entry against the root before calling
                # it missing. Without this, a dataset uploaded through the connector could
                # not be resolved by the scripts and the operator was told the file "no
                # longer exists" while it sat in the workdir.
                if ($inputCsv -and -not (Test-Path -LiteralPath $inputCsv) -and -not [System.IO.Path]::IsPathRooted($inputCsv)) {
                    $rooted = Join-Path $script:JL_ROOT $inputCsv
                    if (Test-Path -LiteralPath $rooted) { $inputCsv = $rooted }
                }

                if ($inputCsv -and (Test-Path -LiteralPath $inputCsv)) {
                    Write-JlInfo "Originating CSV (from dataset map): $inputCsv"
                } else {
                    if ($inputCsv) {
                        Write-JlWarn "Map says the CSV was $inputCsv but that file no longer exists."
                    } elseif ($myDsetId) {
                        Write-JlWarn "No CSV mapping for dataset $myDsetId. The CSV you provide MUST"
                        Write-JlWarn "  be the EXACT one that was encrypted to create this dataset."
                    }
                    $default = ''
                    if ($script:JULENNY_INPUT_CSV) { $default = $script:JULENNY_INPUT_CSV }
                    $inputCsv = Select-JlDataFile "Originating CSV for dataset '$myDsetName'" $default

                    if ($myDsetId) {
                        $existing = @{}
                        if (Test-Path -LiteralPath $csvMapFile) {
                            $tmp = Get-Content -LiteralPath $csvMapFile -Raw | ConvertFrom-Json
                            foreach ($p in $tmp.PSObject.Properties) { $existing[$p.Name] = $p.Value }
                        }
                        $existing[$myDsetId] = $inputCsv
                        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
                        [System.IO.File]::WriteAllText($csvMapFile, (ConvertTo-Json $existing -Depth 5), $utf8NoBom)
                        Write-JlInfo "Mapped dataset $myDsetId -> $inputCsv in $csvMapFile."
                    }
                }

                $slotsCsv = (Get-JlNonZeroSlots $combine) -join ','
                Write-Host ""
                Write-JlStep "Resolving $nonZero non-zero slot(s) against $inputCsv..."
                # Rehash EXACTLY as encrypt did. The column choice was recorded at encrypt
                # time; without it a subset-encrypted file rehashes over every column, matches
                # nothing, and reports zero matches with no error anywhere.
                $colsFile = Join-Path $script:JL_ROOT 'dataset_columns.json'
                $savedCols = ''
                if ($myDsetId -and (Test-Path -LiteralPath $colsFile)) {
                    try {
                        $cm = Get-Content -LiteralPath $colsFile -Raw | ConvertFrom-Json
                        if (Test-JlHasProperty $cm $myDsetId) { $savedCols = "$($cm.$myDsetId)" }
                    } catch { }
                }
                if ($savedCols) {
                    Write-JlInfo "Using the column choice recorded at encrypt time: $savedCols"
                } else {
                    # Every encrypt records its choice, 'all' included, so getting here means
                    # this dataset was encrypted somewhere else. Ask rather than assume:
                    # guessing wrong prints "no matches", which reads like an answer.
                    Write-JlWarn "Nothing is recorded about how this dataset was encrypted."
                    Write-JlWarn "  It was encrypted on another machine, or by another tool."
                    Write-JlWarn "  Answer with the SAME columns that were used then, or nothing will match."
                    $savedCols = Read-JlColumnChoice -InputName $inputName -FilePath $inputCsv
                    if (-not $savedCols) { $savedCols = 'all' }
                }

                $resolveArgs = @(
                    'crypto', 'resolve-indicator',
                    '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
                    '--slots',        $slotsCsv,
                    '--input',        $inputCsv,
                    '--function-def', $functionDefPath,
                    '--input-name',   $inputName
                )
                if ($savedCols) { $resolveArgs += @('--columns', $savedCols) }
                $resolved = Invoke-JlCli -PassThru $resolveArgs
                Write-Host $resolved
            }
        }

        default {
            Write-JlWarn "Unknown output.layout '$outputLayout'. Showing raw combine output."
            Write-Host $combineRaw
        }
    }

    Write-Host ""
    Write-JlSuccess "Decryption complete. The plaintext answer is shown above."
    Write-Host ""
    Write-JlInfo "If the answer is what you expected: keysetup, encryption, computation, and decryption all worked end-to-end."
}

# ============================================================================
# Large-dataset inputs (signature-table). Twin of the lib.sh section.
# ============================================================================
#
# The Joint Record Overlap for Large Datasets functions encode each party's records into
# signature tables. Three things differ from every other input:
#
#   1. The permission's dataset size ("1K"), confirmed by both parties, names the table
#      settings; this toolkit has them built in. It lives on the PERMISSION, not in the
#      function definition.
#   2. The party's role is its input's POSITION in the definition: first = A, second = B.
#   3. What the platform is told is the encoder's platformReport and nothing else: the drop
#      overflow check as a yes/no and the table's shape, never a record count (zero trust). The
#      full report, with the counts, stays on this machine beside the ciphertext.

# The permission's CONFIRMED dataset size ("1K"), or '' while it has none or it is only proposed.
function Get-JlDatasetSize {
    $perm = Get-JlPermission $script:JULENNY_PERMISSION_ID
    if ($perm -and ((Test-JlHasProperty $perm 'datasetSize')) -and $perm.datasetSize -and
        $perm.datasetSize.status -eq 'confirmed') { return [string] $perm.datasetSize.size }
    return ''
}

# A or B, from the input's position in the function definition.
function Get-JlPsiRoleForInput {
    param([Parameter(Mandatory = $true)] $Def, [Parameter(Mandatory = $true)][string] $InputName)
    $names = @($Def.inputs | ForEach-Object { $_.name })
    $index = [array]::IndexOf($names, $InputName)
    if ($index -eq 0) { return 'A' }
    if ($index -eq 1) { return 'B' }
    return ''
}

# Runs the toolkit and returns @{ Code; Stdout; Stderr } without failing the run, so the
# caller can say what went wrong in its own words.
# Stdout is returned as text rather than redirected: `>` in Windows PowerShell 5.1 writes
# UTF-16, which would corrupt the JSON report.
function Invoke-JlCliCapture {
    param([Parameter(Mandatory = $true)][string[]] $CliArgs)
    $exe = 'julenny-toolkit'
    if ($env:JULENNY_TOOLKIT_BIN) { $exe = $env:JULENNY_TOOLKIT_BIN }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $all = & $exe @CliArgs 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $out = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n"
    $err = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n"
    return @{ Code = $code; Stdout = $out; Stderr = $err }
}

function Write-JlUtf8File {
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# Encrypts one large-dataset input for the permission's dataset size: the ciphertext at
# $Output and the encoder's full JSON report at $Report (the report stays on this machine;
# only its platformReport is uploaded).
function Invoke-JlPsiEncryptInput {
    param(
        [Parameter(Mandatory = $true)][string] $CsvPath,
        [Parameter(Mandatory = $true)][string] $FunctionDefPath,
        [Parameter(Mandatory = $true)] $Def,
        [Parameter(Mandatory = $true)][string] $InputName,
        [Parameter(Mandatory = $true)][string] $JointPk,
        [Parameter(Mandatory = $true)][string] $Output,
        [Parameter(Mandatory = $true)][string] $Report,
        [string] $Columns = ''
    )
    # A dataset size the partner has not confirmed yet may still be increased: nothing is
    # encrypted against it until it is (the platform withholds the table settings until then).
    $sizePerm = Get-JlPermission $script:JULENNY_PERMISSION_ID
    if ((Test-JlHasProperty $sizePerm 'datasetSize') -and $sizePerm.datasetSize -and $sizePerm.datasetSize.status -eq 'proposed') {
        $proposed = [string] $sizePerm.datasetSize.size
        if ((Test-JlHasProperty $sizePerm 'yourRole') -and $sizePerm.yourRole -eq 'dataConsumer') {
            Stop-JlWithError "Confirm the dataset size first: your partner proposed up to $proposed records."
        }
        Stop-JlWithError "Waiting for your partner to confirm the dataset size (up to $proposed records). Encryption can start once it's confirmed."
    }
    $datasetSize = Get-JlDatasetSize
    if (-not $datasetSize) {
        Stop-JlWithError "This permission has no dataset size, so this input cannot be encrypted."
    }
    $role = Get-JlPsiRoleForInput -Def $Def -InputName $InputName
    if (-not $role) {
        Stop-JlWithError "Input '$InputName' cannot be encrypted for a dataset size."
    }
    $cliArgs = @(
        'crypto', 'encrypt',
        '--function-def',     $FunctionDefPath,
        '--input-name',       $InputName,
        '--input',            $CsvPath,
        '--joint-public-key', $JointPk,
        '--output',           $Output,
        '--role',             $role,
        '--json'
    )
    # The dataset size names the table settings, which this toolkit has built in, and lets it
    # refuse a file larger than the size (text E).
    $cliArgs += @('--dataset-size', $datasetSize)
    Write-JlInfo ("Encrypting '{0}' for a dataset size of up to {1} records..." -f $InputName, $datasetSize)
    if ($Columns) { $cliArgs += @('--columns', $Columns) }
    $run = Invoke-JlCliCapture $cliArgs
    if ($run.Code -ne 0) {
        # The toolkit's own message, in plain words (it never names table settings here).
        $msg = ($run.Stderr -split "`n" | Where-Object { $_ -match '^error: ' } | Select-Object -First 1) -replace '^error: ', ''
        if (-not $msg) { $msg = "The file could not be encrypted (exit $($run.Code))." }
        Stop-JlWithError $msg
    }
    Write-JlUtf8File -Path $Report -Text $run.Stdout
    $j = $run.Stdout | ConvertFrom-Json
    if (-not ((Test-JlHasProperty $j 'platformReport'))) {
        Stop-JlWithError "The encryption report is incomplete. Encrypt the file again."
    }
    Write-JlSuccess ("Encrypted for a dataset size of up to {0} records." -f $datasetSize)
}

# PUT one file to a signed URL, bound to the size range it was signed with.
function Send-JlPsiFile {
    param([Parameter(Mandatory = $true)][string] $Url, [Parameter(Mandatory = $true)][string] $Path, [string] $Range = '')
    $headers = @{}
    if ($Range) { $headers['x-goog-content-length-range'] = $Range }
    try {
        Invoke-WebRequest -Method PUT -Uri $Url -InFile $Path -ContentType 'application/octet-stream' `
                          -Headers $headers -UseBasicParsing -ErrorAction Stop | Out-Null
    } catch {
        Stop-JlWithError "object storage PUT failed for ${Path}: $($_.Exception.Message) (a 403 here means the file does not match the $Range bytes the URL was signed for)"
    }
}

# Uploads a signature-table input with its platformReport; returns the dataset id.
# Sharded when <output>.manifest.json exists (written only for shards > 1): every shard
# goes through its own signed URL, then the count-free manifest ties them into one dataset.
# The .manifest.local.json beside it holds the counts and is never sent.
function Send-JlPsiDataset {
    param(
        [Parameter(Mandatory = $true)][string] $Output,
        [Parameter(Mandatory = $true)][string] $Report,
        [Parameter(Mandatory = $true)][string] $DatasetName,
        [Parameter(Mandatory = $true)][string] $InputName
    )
    $platformReport = (Get-Content -LiteralPath $Report -Raw | ConvertFrom-Json).platformReport
    $manifestPath = "$Output.manifest.json"

    if (Test-Path -LiteralPath $manifestPath) {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        $dir = Split-Path -Parent $Output
        $files = @($manifest.shardFiles | Sort-Object { [int64] $_.shard })
        $shardBytes = @($files | ForEach-Object { [int64] $_.bytes })
        Write-JlInfo ("Uploading {0} parts ({1} bytes)..." -f $manifest.shards, $manifest.bytes)
        $datasetId = ''
        $from = 0
        while ($null -ne $from) {
            $body = @{
                name          = $DatasetName
                permissionId  = $script:JULENNY_PERMISSION_ID
                shards        = [int64] $manifest.shards
                declaredBytes = [int64] $manifest.bytes
                shardBytes    = $shardBytes
                shardFrom     = [int64] $from
            }
            if ($datasetId) { $body.datasetId = $datasetId }
            $resp = Invoke-JlApi POST "/api/fhe-data-upload/upload-url" -Body $body
            if (-not $resp -or -not ((Test-JlHasProperty $resp 'datasetId'))) {
                Stop-JlWithError "The platform did not return an upload link for every part."
            }
            $datasetId = $resp.datasetId
            foreach ($w in @($resp.shardUrls)) {
                $entry = $files | Where-Object { [int64] $_.shard -eq [int64] $w.shard } | Select-Object -First 1
                $range = ''
                if ((Test-JlHasProperty $w 'contentLengthRange')) { $range = $w.contentLengthRange }
                Send-JlPsiFile -Url $w.uploadUrl -Path (Join-Path $dir $entry.file) -Range $range
            }
            $from = $null
            if ((Test-JlHasProperty $resp 'nextShard') -and $null -ne $resp.nextShard) { $from = $resp.nextShard }
        }
        $confirm = Invoke-JlApi POST "/api/fhe-data-upload/confirm" -Body @{
            datasetId     = $datasetId
            name          = $DatasetName
            kind          = 'ciphertext'
            fileName      = [System.IO.Path]::GetFileName($Output)
            permissionId  = $script:JULENNY_PERMISSION_ID
            inputName     = $InputName
            retentionDays = 90
            shardManifest = $manifest
            psiEncoding   = $platformReport
        }
        return $confirm.datasetId
    }

    $sizeBytes = (Get-Item -LiteralPath $Output).Length
    $reportJson = $platformReport | ConvertTo-Json -Compress -Depth 5
    if ($sizeBytes -lt $script:JL_INLINE_THRESHOLD_BYTES) {
        $boundary = [System.Guid]::NewGuid().ToString()
        $body = New-JlMultipartBody -FilePath $Output -Boundary $boundary -Fields @{
            name        = $DatasetName
            kind        = 'ciphertext'
            inputName   = $InputName
            psiEncoding = $reportJson
        }
        $uri = "$($script:JULENNY_API_BASE)/api/fhe-data-upload?permissionId=$($script:JULENNY_PERMISSION_ID)"
        try {
            $resp = Invoke-JlMultipartPost -Uri $uri -Body $body -Boundary $boundary `
                        -Headers @{ 'x-api-key' = $script:JULENNY_API_KEY }
        } catch {
            Stop-JlWithError "Dataset upload failed: $(Get-JlHttpErrorDetail $_)"
        }
        return $resp.datasetId
    }

    $urlResp = Invoke-JlApi POST "/api/fhe-data-upload/upload-url" -Body @{
        name = $DatasetName; permissionId = $script:JULENNY_PERMISSION_ID
    }
    $range = ''
    if ((Test-JlHasProperty $urlResp 'contentLengthRange')) { $range = $urlResp.contentLengthRange }
    Send-JlPsiFile -Url $urlResp.uploadUrl -Path $Output -Range $range
    $confirm = Invoke-JlApi POST "/api/fhe-data-upload/confirm" -Body @{
        datasetId     = $urlResp.datasetId
        name          = $DatasetName
        kind          = 'ciphertext'
        fileName      = [System.IO.Path]::GetFileName($Output)
        permissionId  = $script:JULENNY_PERMISSION_ID
        inputName     = $InputName
        retentionDays = 90
        psiEncoding   = $platformReport
    }
    return $confirm.datasetId
}

# The large-dataset count's answer: one total, read for the permission's dataset size.
function Invoke-JlPsiCombineCount {
    param([Parameter(Mandatory = $true)][string] $PeerPartial, [Parameter(Mandatory = $true)][string] $MyPartial)
    $datasetSize = Get-JlDatasetSize
    if (-not $datasetSize) {
        Stop-JlWithError "This permission has no dataset size, so the count cannot be read."
    }
    $raw = Invoke-JlCli -PassThru @(
        'crypto', 'combine',
        '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
        '--partials',     $PeerPartial, $MyPartial,
        '--dataset-size', $datasetSize,
        '--json'
    )
    $answer = ($raw | ConvertFrom-Json).answer
    Write-Host ""
    Write-JlSuccess "Answer: $answer"
}

# The large-dataset ITEMIZED answer: the rows of this party's own CSV that the other party also
# holds. Combining writes the decoded masks to a local file, and `crypto resolve-rows` rebuilds this
# party's table from the CSV it encrypted and writes the matching rows. Same CSV and column lookups
# as the compact itemized functions: the dataset map first, then ask. Twin of psi_resolve_itemized.
function Invoke-JlPsiResolveItemized {
    param(
        [Parameter(Mandatory = $true)][string] $PeerPartial,
        [Parameter(Mandatory = $true)][string] $MyPartial,
        [Parameter(Mandatory = $true)] $Def,
        [Parameter(Mandatory = $true)][string] $FunctionDefPath,
        [Parameter(Mandatory = $true)][string] $ExecId
    )
    $masks = Join-Path $script:JL_KEYS_DIR "exec-$ExecId.masks.json"
    $out   = Join-Path $script:JL_ROOT "exec-$ExecId.matches.csv"
    Invoke-JlCli -PassThru @(
        'crypto', 'combine',
        '--context-spec', $script:JULENNY_CRYPTO_CONTEXT_SPEC,
        '--partials',     $PeerPartial, $MyPartial,
        '--out-file',     $masks,
        '--json'
    ) | Out-Null

    # The result is laid out for the viewer's input: A is the first input, B the second.
    $viewer = (Get-Content -LiteralPath $masks -Raw | ConvertFrom-Json).viewer
    $inputIdx = 1
    if ($viewer -eq 'A') { $inputIdx = 0 }
    $inputName = @($Def.inputs)[$inputIdx].name

    $execDoc = Invoke-JlApi GET "/api/executions/$ExecId" -AllowFailure
    $myDsetId = ''
    if ($execDoc -and ((Test-JlHasProperty $execDoc 'inputDatasetIds'))) {
        $ids = @($execDoc.inputDatasetIds)
        if ($inputIdx -lt $ids.Count) { $myDsetId = $ids[$inputIdx] }
    }
    $csvMapFile = Join-Path $script:JL_ROOT 'dataset_csv_map.json'
    $inputCsv = ''
    if ($myDsetId -and (Test-Path -LiteralPath $csvMapFile)) {
        $csvMap = Get-Content -LiteralPath $csvMapFile -Raw | ConvertFrom-Json
        if ((Test-JlHasProperty $csvMap $myDsetId)) { $inputCsv = $csvMap.$myDsetId }
    }
    if ($inputCsv -and -not (Test-Path -LiteralPath $inputCsv) -and -not [System.IO.Path]::IsPathRooted($inputCsv)) {
        $rooted = Join-Path $script:JL_ROOT $inputCsv
        if (Test-Path -LiteralPath $rooted) { $inputCsv = $rooted }
    }
    if (-not $inputCsv -or -not (Test-Path -LiteralPath $inputCsv)) {
        Write-JlWarn "The CSV you provide MUST be the exact one that was encrypted for this dataset."
        $default = ''
        if ($script:JULENNY_INPUT_CSV) { $default = $script:JULENNY_INPUT_CSV }
        $inputCsv = Select-JlDataFile "Originating CSV for input '$inputName'" $default
        if ($myDsetId) { Set-JlJsonMapEntry -Path $csvMapFile -Key $myDsetId -Value $inputCsv }
    }

    $colsFile = Join-Path $script:JL_ROOT 'dataset_columns.json'
    $cols = ''
    if ($myDsetId -and (Test-Path -LiteralPath $colsFile)) {
        try {
            $cm = Get-Content -LiteralPath $colsFile -Raw | ConvertFrom-Json
            if (Test-JlHasProperty $cm $myDsetId) { $cols = "$($cm.$myDsetId)" }
        } catch { }
    }
    if (-not $cols) {
        Write-JlWarn "Nothing is recorded about which columns were matched on when this dataset was encrypted."
        Write-JlWarn "  Answer with the SAME columns that were used then, or nothing will match."
        $cols = Read-JlColumnChoice -InputName $inputName -FilePath $inputCsv
        if (-not $cols) { $cols = 'all' }
    }

    $resolveArgs = @(
        'crypto', 'resolve-rows',
        '--masks',        $masks,
        '--input',        $inputCsv,
        '--function-def', $FunctionDefPath,
        '--input-name',   $inputName,
        '--out-file',     $out
    )
    if ($cols -ne 'all') { $resolveArgs += @('--columns', $cols) }
    $datasetSize = Get-JlDatasetSize
    if (-not $datasetSize) {
        Stop-JlWithError "This permission has no dataset size, so the matching rows cannot be found."
    }
    $resolveArgs += @('--dataset-size', $datasetSize)
    Write-Host ""
    Write-JlStep "Finding the rows of $inputCsv that the other party also holds..."
    Invoke-JlCli $resolveArgs
    Remove-Item -LiteralPath $masks -ErrorAction SilentlyContinue
    Write-Host ""
    Write-JlSuccess "The matching rows are in: $out"
}
