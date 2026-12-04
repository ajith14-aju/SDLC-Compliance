# Five-Minute Secret-Gate Demo

This demo exercises the deterministic slice: gitleaks SARIF, the isolated
`CTRL-SEC-001` legacy demo control, the OPA/Rego policy, a signed Tier 0 ledger,
and the required GitHub Actions check.
The editor's current-file command uses
`sdlc check --base HEAD --head HEAD --file <saved-file> --json`; it is a separate
advisory working-tree scan and never replaces the required CI check.

> **NOT FOR PRODUCTION:** The JSONL ledger and `LocalDevSigner` are local Tier 0
> components. The demo canary below is deliberately fake; never paste a real secret
> into a repository, even temporarily.

## One-Time Setup

Prerequisites: Python 3.12+, Git, Go, OPA v1.23.0, GitHub CLI (`gh`) authenticated
to the sandbox, and GitHub Actions enabled.

From the repository root in PowerShell:

```powershell
python -m pip install -e ".\engine[test]"
go install github.com/zricethezav/gitleaks/v8@v8.24.2
$env:PATH += ";" + (Join-Path (go env GOPATH) "bin")
$opaVersion = (Get-Content policies\rego\OPA_VERSION).Trim()
$opaDirectory = Join-Path $PWD ".sdlc\bin"
New-Item -ItemType Directory -Force $opaDirectory | Out-Null
$opaPath = Join-Path $opaDirectory "opa.exe"
Invoke-WebRequest -Uri ("https://github.com/open-policy-agent/opa/releases/download/v{0}/opa_windows_amd64.exe" -f $opaVersion) -OutFile $opaPath
$expected = "ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c"
$actual = (Get-FileHash $opaPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "OPA checksum mismatch" }
$env:SDLC_OPA_BINARY = $opaPath
```

Create a disposable GitHub repository, push this scaffold, and enable the reusable
workflow. On the sandbox repository, add branch protection for `main` and select the
`sdlc-check` job check run (GitHub may display it as `SDLC Governance / sdlc-check`)
as required before merging. Do not use a production repository or a real credential.
The PR entry uses `pull_request_target` with read-only permissions, checks out the
untrusted commit only as data, and installs the CLI, demo control, and Rego policy
from the protected base commit. CI runtime state and temporary SARIF are kept under
the runner's temporary directory, not inside the PR-controlled checkout. Do not add
steps that execute PR-supplied code or expose write-capable secrets in this workflow.

## Demo

1. **Create and push the PR branch with a fake canary (about 1 minute).**

   ```powershell
   git checkout main
   git pull
   git checkout -b demo/secret-gate
   New-Item -ItemType Directory -Force src | Out-Null
   'password = "training-demo-not-a-real-password-7c3a"' | Set-Content src\demo_secret.py
   git add src\demo_secret.py
   git commit -m "test: add fake secret canary"
   git push -u origin demo/secret-gate
   gh pr create --base main --head demo/secret-gate --title "Secret gate demo" --body "Fake canary only"
   ```

2. **Observe the authoritative Block.** The required `sdlc-check` run fails and the
   sanitized summary shows only `CTRL-SEC-001` and `src/demo_secret.py:<line>`. It must
   not include a source snippet or the canary value.

3. **Remove the secret from PR history and force-push the repaired demo branch.**
   Because gitleaks scans commits in the PR range, merely adding a later deletion
   commit leaves the original leaked value in Git history and correctly stays blocked.
   Amend the disposable demo commit so the PR history contains only the fixed content:

   ```powershell
   Remove-Item src\demo_secret.py
   git add -A
   git commit --amend --no-edit
   git push --force-with-lease
   ```

   The force push is limited to this disposable demo branch; never rewrite a shared
   or protected branch.

4. **Observe the authoritative Pass and verify local evidence.** The new required
   check passes. To retain both local demonstration runs in one local JSONL ledger,
   run the same CLI on the bad commit before amending and on the repaired commit after
   amending. Local results are advisory, not gate evidence:

   ```powershell
   sdlc check --base origin/main --head <bad-commit-sha>
   sdlc check --base origin/main --head HEAD
   sdlc-ledger verify
   ```

   The first local command returns nonzero because it found a blocking-policy
   finding, but prints `ADVISORY - NOT THE GATE`; only the GitHub Actions check is
   authoritative. The CI jobs independently preserve each authoritative run's ledger
   and public verification key as workflow artifacts.

5. **Prove tamper detection.** Preserve the file so it can be restored after the demo:

   ```powershell
   Copy-Item .sdlc\ledger.jsonl .sdlc\ledger.backup
   $bytes = [System.IO.File]::ReadAllBytes(".sdlc\ledger.jsonl")
   $bytes[0] = $bytes[0] -bxor 1
   [System.IO.File]::WriteAllBytes(".sdlc\ledger.jsonl", $bytes)
   sdlc-ledger verify
   ```

   Verification must fail. Restore the demo file:

   ```powershell
   Move-Item -Force .sdlc\ledger.backup .sdlc\ledger.jsonl
   sdlc-ledger verify
   ```

The local private signing key remains in `.sdlc/local-dev-ed25519.json`; never commit
it. The CI artifact contains only the ledger and public key. Both keys and ledgers are
Tier 0 demo evidence and are **NOT FOR PRODUCTION**.
