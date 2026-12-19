# Console summary and self-contained HTML/JSON reports.

function Write-UFSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Report, [switch] $ShowOk)
    $os = $Report.Os
    Write-Host ''
    Write-Host ('  Windows Update health: {0}' -f $Report.ComputerName) -ForegroundColor White
    if ($os) { Write-Host ('  {0} {1} (build {2}.{3})' -f $os.Caption, $os.DisplayVersion, $os.Build, $os.Ubr) -ForegroundColor DarkGray }
    $vColor = switch ($Report.Verdict) { 'Healthy' { 'Green' } 'Degraded' { 'Yellow' } default { 'Red' } }
    Write-Host ('  Verdict: {0}' -f $Report.Verdict.ToUpperInvariant()) -ForegroundColor $vColor
    Write-Host ''
    foreach ($f in $Report.Findings) {
        if ($f.Severity -eq 'OK' -and -not $ShowOk) { continue }
        $c = switch ($f.Severity) { 'Critical' { 'Red' } 'Warning' { 'Yellow' } 'Info' { 'Cyan' } default { 'Green' } }
        $tag = switch ($f.Severity) { 'Critical' { 'CRIT' } 'Warning' { 'WARN' } 'Info' { 'INFO' } default { ' OK ' } }
        Write-Host ('  [{0}] {1}' -f $tag, $f.Title) -ForegroundColor $c
        if ($f.Detail) { Write-Host ('         {0}' -f $f.Detail) -ForegroundColor Gray }
        foreach ($e in ($f.Evidence | Select-Object -First 3)) { Write-Host ('         - {0}' -f $e) -ForegroundColor DarkGray }
        foreach ($a in $f.Advice) { if ($a) { Write-Host ('         > {0}' -f $a) -ForegroundColor DarkYellow } }
    }
    $okCount = @($Report.Findings | Where-Object { $_.Severity -eq 'OK' }).Count
    if (-not $ShowOk -and $okCount) { Write-Host ('  ({0} checks passed)' -f $okCount) -ForegroundColor DarkGreen }
    Write-Host ''
}

function Write-UFPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Plan)
    if (-not $Plan.Selected -and -not $Plan.Deferred) {
        Write-Host '  No repairs needed.' -ForegroundColor Green
        Write-Host ''
        return
    }
    if ($Plan.Selected) {
        $mins = ($Plan.Selected | Measure-Object -Property Minutes -Sum).Sum
        Write-Host ('  Repair plan (level {0}, about {1} min):' -f $Plan.Level, $mins) -ForegroundColor White
        $i = 1
        foreach ($r in $Plan.Selected) {
            $undo = if ($r.Reversible) { 'undoable' } else { 'one-way' }
            Write-Host ('   {0}. {1} [{2}, {3}]' -f $i, $r.Name, $r.Id, $undo) -ForegroundColor Cyan
            Write-Host ('      {0}' -f $r.Description) -ForegroundColor Gray
            if ($r.Because) { Write-Host ('      because: {0}' -f (($r.Because | Select-Object -First 2) -join '; ')) -ForegroundColor DarkGray }
            $i++
        }
    }
    if ($Plan.Deferred) {
        Write-Host '  Held back:' -ForegroundColor White
        foreach ($r in $Plan.Deferred) { Write-Host ('   - {0} [{1}]: {2}' -f $r.Name, $r.Id, $r.Why) -ForegroundColor DarkYellow }
    }
    Write-Host ''
}

function ConvertTo-UFHtml {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Report)
    function E([object] $s) { [System.Net.WebUtility]::HtmlEncode([string] $s) }
    $sb = New-Object System.Text.StringBuilder
    $verdictClass = $Report.Verdict.ToLowerInvariant()
    $os = $Report.Os
    [void] $sb.Append(@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Windows Update Repair - $(E $Report.ComputerName)</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1b1f24;--muted:#5b6570;--line:#e3e6ea;--crit:#c62828;--warn:#b26a00;--info:#1565c0;--ok:#2e7d32}
@media (prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--fg:#e6e9ee;--muted:#9aa4af;--line:#2a3038;--crit:#ef5350;--warn:#ffb74d;--info:#64b5f6;--ok:#81c784}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1000px;margin:0 auto;padding:24px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}
.verdict{display:inline-block;font-weight:700;padding:4px 12px;border-radius:999px;color:#fff}
.verdict.healthy{background:var(--ok)}.verdict.degraded{background:var(--warn)}.verdict.broken{background:var(--crit)}
.f{border-left:4px solid var(--line)}.f.critical{border-left-color:var(--crit)}.f.warning{border-left-color:var(--warn)}.f.info{border-left-color:var(--info)}.f.ok{border-left-color:var(--ok)}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin-right:6px}
.critical .sev{color:var(--crit)}.warning .sev{color:var(--warn)}.info .sev{color:var(--info)}.ok .sev{color:var(--ok)}
ul{margin:6px 0 0 18px;padding:0}code,.mono{font-family:Consolas,Menlo,monospace;font-size:12.5px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.tag{display:inline-block;font-size:11px;padding:1px 8px;border-radius:999px;border:1px solid var(--line);margin-left:6px}
.done{color:var(--ok)}.failed{color:var(--crit)}.skipped,.dryrun{color:var(--muted)}
</style></head><body><main>
<h1>Windows Update health: $(E $Report.ComputerName)</h1>
<div class="muted">$(E $os.Caption) $(E $os.DisplayVersion) &middot; build $(E $os.Build).$(E $os.Ubr) &middot; generated $(E $Report.GeneratedLocal) &middot; OS Windows Update Repair $(E $Report.Version)</div>
<p><span class="verdict $verdictClass">$(E $Report.Verdict)</span></p>
"@)
    if ($Report.PSObject.Properties['Repairs'] -and $Report.Repairs) {
        [void] $sb.Append('<h2>Repairs</h2><div class="card"><table><tr><th>Repair</th><th>Result</th><th>Details</th><th>Time</th></tr>')
        foreach ($r in $Report.Repairs) {
            [void] $sb.Append(('<tr><td>{0} <span class="tag">{1}</span></td><td class="{2}">{3}</td><td>{4}</td><td>{5}s</td></tr>' -f (E $r.Name), (E $r.Id), (E $r.Status.ToLowerInvariant()), (E $r.Status), (E $r.Message), (E $r.Seconds)))
        }
        [void] $sb.Append('</table></div>')
        if ($Report.PSObject.Properties['VerdictBefore']) {
            [void] $sb.Append(('<p class="muted">Before repairs: <b>{0}</b> &rarr; after: <b>{1}</b>. Undo with <code>.\WindowsUpdateRepair.ps1 -Undo -RunId {2}</code></p>' -f (E $Report.VerdictBefore), (E $Report.Verdict), (E $Report.RunId)))
        }
    }
    if ($Report.PSObject.Properties['Updates']) {
        [void] $sb.Append('<h2>Missing updates</h2>')
        if ($Report.PSObject.Properties['BypassWsus'] -and $Report.BypassWsus) {
            [void] $sb.Append('<div class="card">Searched and installed from Microsoft with WSUS bypassed for the run; the WSUS settings were put back afterwards.</div>')
        }
        if ($Report.PSObject.Properties['ScanCode'] -and $Report.ScanCode) {
            [void] $sb.Append(('<div class="card f critical">Windows Update could not search for updates at first: <code>{0}</code></div>' -f (E $Report.ScanCode)))
        }
        if (-not $Report.Updates) {
            if (-not ($Report.PSObject.Properties['ScanCode'] -and $Report.ScanCode)) { [void] $sb.Append('<div class="card">No updates were missing.</div>') }
        } else {
            [void] $sb.Append('<div class="card"><table><tr><th>Update</th><th>KB</th><th>Before</th><th>Result</th><th>Why</th></tr>')
            foreach ($u in $Report.Updates) {
                $cls = switch -Wildcard ($u.Outcome) { 'Installed*' { 'done' } 'StillFailing' { 'failed' } default { 'skipped' } }
                [void] $sb.Append(('<tr><td>{0}</td><td class="mono">{1}</td><td>{2}</td><td class="{3}">{4}</td><td>{5}</td></tr>' -f (E $u.Title), (E $u.Kb), (E $u.Before), $cls, (E $u.Outcome), (E $u.Why)))
            }
            [void] $sb.Append('</table></div>')
        }
    }
    [void] $sb.Append('<h2>Findings</h2>')
    foreach ($f in $Report.Findings) {
        $cls = $f.Severity.ToLowerInvariant()
        [void] $sb.Append(('<div class="card f {0}"><div><span class="sev">{1}</span><b>{2}</b><span class="tag">{3}</span></div>' -f $cls, (E $f.Severity), (E $f.Title), (E $f.Category)))
        if ($f.Detail) { [void] $sb.Append(('<div>{0}</div>' -f (E $f.Detail))) }
        if ($f.Evidence) { [void] $sb.Append('<ul class="mono muted">'); foreach ($e in $f.Evidence) { [void] $sb.Append(('<li>{0}</li>' -f (E $e))) }; [void] $sb.Append('</ul>') }
        if ($f.Advice) { [void] $sb.Append('<ul>'); foreach ($a in $f.Advice) { if ($a) { [void] $sb.Append(('<li>{0}</li>' -f (E $a))) } }; [void] $sb.Append('</ul>') }
        if ($f.Recommends) { [void] $sb.Append(('<div class="muted">Repairs: <code>{0}</code></div>' -f (E ($f.Recommends -join ', ')))) }
        if ($f.Reference) { [void] $sb.Append(('<div class="muted"><a href="{0}" rel="noopener noreferrer">Reference</a></div>' -f (E $f.Reference))) }
        [void] $sb.Append('</div>')
    }
    $hist = $null
    if ($Report.Facts -and $Report.Facts.History) { $hist = $Report.Facts.History }
    if ($hist -and $hist.Items) {
        [void] $sb.Append('<h2>Recent update history</h2><div class="card"><table><tr><th>Date</th><th>Update</th><th>Result</th><th>Code</th></tr>')
        foreach ($h in ($hist.Items | Select-Object -First 25)) {
            $code = ''
            if ($h.HResult -and $h.HResult -ne '0x00000000') { $code = $h.HResult }
            [void] $sb.Append(('<tr><td class="mono">{0}</td><td>{1}</td><td>{2}</td><td class="mono">{3}</td></tr>' -f (E $h.Date), (E $h.Title), (E $h.Result), (E $code)))
        }
        [void] $sb.Append('</table></div>')
    }
    [void] $sb.Append('<p class="muted">Read-only diagnosis unless repairs are listed above. Findings are likely causes based on local evidence, not certainties.</p></main></body></html>')
    $sb.ToString()
}

function Save-UFReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Report, [Parameter(Mandatory)] [string] $Directory, [string] $BaseName = 'report')
    if (-not (Test-Path -LiteralPath $Directory)) { New-Item -ItemType Directory -Path $Directory -Force | Out-Null }
    $json = Join-Path $Directory ($BaseName + '.json')
    $html = Join-Path $Directory ($BaseName + '.html')
    $Report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $json -Encoding UTF8
    ConvertTo-UFHtml -Report $Report | Set-Content -LiteralPath $html -Encoding UTF8
    [pscustomobject]@{ Json = $json; Html = $html }
}
