# Git Workflow, Branching, Commits & Release Process

## 1. Branching Strategy (Trunk-Based)

- **`main` is the single long-lived trunk.** It is always releasable and protected by [main-branch-protection.json](../.github/rulesets/main-branch-protection.json).
- **Short-lived feature/fix branches:** Branch off `main` (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`), keep branches small (< 1–2 days), and merge via squash-or-merge PR after all required status checks and CODEOWNERS reviews pass.
- **No direct pushes or force-pushes to `main`.** All commits must be cryptographically signed (`git commit -S`).

## 2. Conventional Commit Standard (`Refs: REQ-###`)

Format:

```text
<type>(<scope>): <imperative summary>

Refs: REQ-021
```

- Allowed `<type>`: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `ci`, `build`, `chore`.
- Example: `feat(ledger): add anchoring  Refs: REQ-021`

## 3. Git Commands Cheat Sheet

```bash
# 1. Initialize repo & create initial signed commit
git init -b main
git add .
git commit -S -m "chore(repo): initialize council-sdlc governance platform"

# 2. Connect remote & push main
git remote add origin https://github.com/<org>/council-sdlc.git
git push -u origin main

# 3. Create a short-lived feature branch
git checkout -b feat/ledger-anchoring
# ... edit and test ...
git add engine/app/ledger/ engine/tests/
git commit -S -m "feat(ledger): add anchoring" -m "Refs: REQ-021"
git push -u origin feat/ledger-anchoring

# 4. Open PR -> pass checks -> merge to main -> sync local main
git checkout main
git pull --ff-only origin main
git branch -d feat/ledger-anchoring

# 5. Tag a release & push tag (triggers .github/workflows/release.yml)
git tag -s v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

## 4. Applying Branch Protection Ruleset

Import the ruleset into GitHub via GitHub CLI:

```bash
gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  /repos/<org>/council-sdlc/rulesets \
  --input .github/rulesets/main-branch-protection.json
```

## 5. Release Process (`tag -> changelog -> signed artefacts -> Marketplace publish`)

1. Update `extension/CHANGELOG.md` and bump versions (`extension/package.json`, `engine/pyproject.toml`).
2. Create and push a signed tag `vX.Y.Z` (`git tag -s vX.Y.Z -m "Release vX.Y.Z" && git push origin vX.Y.Z`).
3. [release.yml](../.github/workflows/release.yml) automatically:
   - Builds multi-stage `engine` and `proxy` container images and gates on **Trivy** (`CRITICAL,HIGH`).
   - Generates **Syft** CycloneDX SBOM (`release-sbom.cdx.json`) and signs images + SBOM with **Cosign**.
   - Attests **SLSA build provenance** (`actions/attest-build-provenance`).
   - Packages standard and offline `.vsix` bundles and publishes to VS Code Marketplace (`VSCE_PAT`) and Open VSX (`OVSX_PAT`).
