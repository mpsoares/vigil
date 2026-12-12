#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$target = if ($env:INPUT_TARGET) { $env:INPUT_TARGET } else { "." }
$vigilBin = if ($env:INPUT_VIGILPATH) { $env:INPUT_VIGILPATH } else { "vigil" }
$failOn = if ($env:INPUT_FAILON) { $env:INPUT_FAILON } else { "high" }
$minSev = $env:INPUT_MINSEVERITY
$enrich = if ($env:INPUT_ENRICH) { $env:INPUT_ENRICH } else { "none" }
$publishSarif = ($env:INPUT_PUBLISHSARIF -eq "true")
$postPrComment = ($env:INPUT_POSTPRCOMMENT -eq "true")

$outDir = Join-Path ($env:AGENT_TEMPDIRECTORY ?? [System.IO.Path]::GetTempPath()) "vigil-ado"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$sarifPath = Join-Path $outDir "vigil.sarif"
$prCommentPath = Join-Path $outDir "vigil-pr.md"

$baseArgs = @("scan", $target, "--no-tui", "--fail-on", $failOn, "--enrich", $enrich)
if ($minSev) { $baseArgs += @("--min-severity", $minSev) }
if ($env:INPUT_EXTRAARGS) { $baseArgs += ($env:INPUT_EXTRAARGS -split '\s+') }

& $vigilBin @baseArgs --format sarif --output $sarifPath
$exitCode = $LASTEXITCODE

& $vigilBin @baseArgs --format pr-comment --output $prCommentPath | Out-Null

if ($publishSarif -and (Test-Path $sarifPath)) {
    Write-Host "##vso[artifact.upload containerfolder=CodeAnalysisLogs;artifactname=CodeAnalysisLogs]$sarifPath"
}

if ($postPrComment -and $env:SYSTEM_PULLREQUEST_PULLREQUESTID -and $env:SYSTEM_ACCESSTOKEN -and (Test-Path $prCommentPath)) {
    $body = Get-Content -Raw -Path $prCommentPath
    $marker = "<!-- vigil-pr-comment -->"
    $baseUri = "$($env:SYSTEM_COLLECTIONURI)$($env:SYSTEM_TEAMPROJECT)/_apis/git/repositories/$($env:BUILD_REPOSITORY_ID)/pullRequests/$($env:SYSTEM_PULLREQUEST_PULLREQUESTID)/threads?api-version=7.1"
    $headers = @{ Authorization = "Bearer $($env:SYSTEM_ACCESSTOKEN)"; "Content-Type" = "application/json" }

    $threads = (Invoke-RestMethod -Uri $baseUri -Headers $headers -Method Get).value
    $existingThread = $null
    $existingCommentId = $null
    foreach ($t in $threads) {
        foreach ($c in $t.comments) {
            if ($c.content -and $c.content.Contains($marker)) {
                $existingThread = $t.id
                $existingCommentId = $c.id
                break
            }
        }
        if ($existingThread) { break }
    }

    if ($existingThread) {
        $patchUri = "$($env:SYSTEM_COLLECTIONURI)$($env:SYSTEM_TEAMPROJECT)/_apis/git/repositories/$($env:BUILD_REPOSITORY_ID)/pullRequests/$($env:SYSTEM_PULLREQUEST_PULLREQUESTID)/threads/$existingThread/comments/$existingCommentId?api-version=7.1"
        Invoke-RestMethod -Uri $patchUri -Headers $headers -Method Patch -Body (@{ content = $body } | ConvertTo-Json -Depth 4) | Out-Null
    } else {
        $payload = @{
            comments = @(@{ parentCommentId = 0; content = $body; commentType = 1 })
            status   = 1
        } | ConvertTo-Json -Depth 5
        Invoke-RestMethod -Uri $baseUri -Headers $headers -Method Post -Body $payload | Out-Null
    }
}

exit $exitCode
