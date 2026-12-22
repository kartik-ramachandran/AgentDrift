# Enroll this Windows machine with an agentdrift hub and schedule the worker (current user, no admin).
#   .\install-worker.ps1 -Hub https://agentdrift.example.com -Roots C:\Code,C:\Others -AgentLogs
# You are prompted for the worker token (input hidden); it is stored owner-only in ~/.agentdrift-worker.
param(
    [Parameter(Mandatory = $true)][string]$Hub,
    [string[]]$Roots = @(),
    [switch]$AgentLogs,
    [int]$EveryMinutes = 15
)
$ErrorActionPreference = "Stop"

$enroll = @("worker", "enroll", "--hub", $Hub)
foreach ($root in $Roots) { $enroll += @("--root", $root) }
if ($AgentLogs) { $enroll += "--agent-logs" }

agentdrift-fleet @enroll
agentdrift-fleet worker run --once
agentdrift-fleet worker schedule --every $EveryMinutes --apply
Write-Host "Worker scheduled every $EveryMinutes minutes as task 'agentdrift-fleet-worker'."
