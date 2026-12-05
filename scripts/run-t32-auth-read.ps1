param()

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $repoRoot
$artifacts = Join-Path $repoRoot 'artifacts'
New-Item -ItemType Directory -Path $artifacts -Force | Out-Null
$credentialFile = Join-Path $artifacts 't32-auth-credential.json'
$approvalFile = Join-Path $artifacts 't32-auth-read-approval.json'
$configFile = Join-Path $artifacts 't32-auth-read-config.json'
$siteOrigin = 'https://elandrofurntiture.netlify.app'
$authOrigin = 'https://ucqcqxskoujlvxpxhmne.supabase.co'
$accountRef = 'elandro-admin-test'
$now = [DateTime]::UtcNow
$start = $now.AddMinutes(-1).ToString('o')
$end = $now.AddHours(1).ToString('o')
$utf8 = [System.Text.UTF8Encoding]::new($false)

$config = @{
  version = 1; profile = 'quick';
  target = @{ baseUrl = "$siteOrigin/admin" }
  scope = @{ mode = 'staging'; allowedOrigins = @($siteOrigin, $authOrigin);
    maxPages = 4; maxDepth = 0; maxRequests = 100;
    maxBytes = 10000000; maxDurationMs = 180000 }
  auditors = @('navigation', 'compatibility'); browsers = @('chromium');
  viewports = @(@{ width = 375; height = 812 }); evidence = @{ screenshots = 'never' }
}
$approval = @{
  approvalId = 'owner-auth-read-' + $now.ToString('yyyyMMddHHmmss')
  project = 'owevra-v1-staging'; operator = 'site-owner'
  permissionReference = 'CHAT-2026-12-05-T32-ADMIN-AUTH'
  permissionBasis = 'written-authorization'; domainOwnershipOnly = $false
  environment = 'staging'; allowedOrigins = @($siteOrigin, $authOrigin)
  allowedModes = @('authenticated-read'); allowedMethods = @('GET', 'OPTIONS', 'POST')
  limits = @{ maxRequestsPerSecond = 100; maxRequests = 100;
    maxDurationMs = 180000; maxPages = 4; maxBytes = 10000000 }
  permittedTestAccountRefs = @(@{ accountRef = $accountRef; role = 'admin';
    credentialRef = 'local:t32-elandro-admin'; maxTtlSeconds = 3600;
    allowedOrigins = @($siteOrigin, $authOrigin) })
  issuedAt = $start; expiresAt = $end; revoked = $false
  reviewer = @{ reviewerId = 'pending-independent-review'; status = 'pending';
    approvedModes = @(); approvedEgress = $false }
  temporaryOwnerApproval = @{ ownerId = 'site-owner';
    writtenApprovalRef = 'CHAT-2026-12-05-T32-ADMIN-AUTH';
    approvedAt = $start; expiresAt = $end;
    approvedModes = @('authenticated-read'); approvedEgress = $true;
    reason = 'Owner authorized bounded admin login check using supplied test credential' }
}

try {
  if (Test-Path -LiteralPath $credentialFile) {
    throw 'A prior credential file exists. Remove it locally before retrying.'
  }
  [System.IO.File]::WriteAllText($configFile, ($config | ConvertTo-Json -Depth 20), $utf8)
  [System.IO.File]::WriteAllText($approvalFile, ($approval | ConvertTo-Json -Depth 20), $utf8)

  pnpm build
  if ($LASTEXITCODE -ne 0) { throw 'Workspace build failed' }
  Copy-Item -LiteralPath 'workers/egress-broker/dist/index.js' -Destination 'infrastructure/docker/bundles/egress-broker/dist/index.js' -Force
  Copy-Item -LiteralPath 'workers/browser/dist/auth-read.js' -Destination 'infrastructure/docker/bundles/browser-worker/dist/auth-read.js' -Force
  Copy-Item -LiteralPath 'workers/browser/dist/main.js' -Destination 'infrastructure/docker/bundles/browser-worker/dist/main.js' -Force
  Copy-Item -LiteralPath 'workers/browser/dist/index.js' -Destination 'infrastructure/docker/bundles/browser-worker/dist/index.js' -Force
  Copy-Item -LiteralPath 'packages/browser/dist/session.js' -Destination 'infrastructure/docker/bundles/browser-worker/node_modules/@owerva/browser/dist/session.js' -Force
  podman build --pull=never -f infrastructure/docker/egress-broker.Containerfile -t owerva-egress-broker:local .
  if ($LASTEXITCODE -ne 0) { throw 'Broker image build failed' }
  podman build --pull=never -f infrastructure/docker/browser-worker.Containerfile -t owerva-browser-worker:local .
  if ($LASTEXITCODE -ne 0) { throw 'Browser image build failed' }

  $secure = Read-Host 'Enter the Elandro test-admin password (input hidden)' -AsSecureString
  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  try { $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
  try {
    [System.IO.File]::WriteAllText($credentialFile,
      (@{ email = 'admin@elandro.lk'; password = $password } | ConvertTo-Json -Compress), $utf8)
  } finally { $password = $null; $secure.Dispose() }

  node apps/cli/dist/index.js scan-auth-read --config $configFile --approval $approvalFile `
    --credential-file $credentialFile --account-ref $accountRef `
    --login-path /admin/login --protected-path /admin /admin/products
  if ($LASTEXITCODE -ne 0) { throw "Contained check ended with exit code $LASTEXITCODE" }
} finally {
  Remove-Item -LiteralPath $credentialFile -Force -ErrorAction SilentlyContinue
}
