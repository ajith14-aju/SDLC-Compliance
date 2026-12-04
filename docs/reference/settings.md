# Extension Settings Reference (Generated)

> Generated from `extension/package.json` (`council-sdlc` v`0.1.0`).

| Setting | Type | Default | Scope | Description |
| --- | --- | --- | --- | --- |
| `sdlc.catalog.path` | string | `"catalog"` | `machine-overridable` | Path to the versioned control catalog directory. |
| `sdlc.dataClassification` | `public` / `internal` / `sensitive` / `unsure` | `"unsure"` | `resource` | Default repository data classification used by the engine egress gate. |
| `sdlc.diagnostics.debounceMs` | integer | `250` | `resource` | Debounce delay in milliseconds before triggering fast inline analysis. |
| `sdlc.diagnostics.maxPerFile` | integer | `50` | `resource` | Maximum number of inline SDLC Governance diagnostics displayed per file. |
| `sdlc.egress.thirdPartyAgents` | `off` / `minimal` / `snippetsNonSensitive` | `"minimal"` | `resource` | Controls what third-party editor agents may receive through the engine egress gate. |
| `sdlc.enforcement.onSave` | `off` / `fast` | `"fast"` | `resource` | Run fast deterministic single-file checks automatically on document save. |
| `sdlc.engineMode` | `local` / `server` / `modelB` | `"local"` | `machine-overridable` | Engine execution mode: local (advisory sidecar), server (authoritative remote), or modelB (managed zero-retention remote). |
| `sdlc.engineUrl` | string | `"http://127.0.0.1:8000"` | `machine-overridable` | Base URL of the Council SDLC FastAPI engine. |
| `sdlc.failBehavior` | `block` / `warn` / `failOpenAdvisory` | `"warn"` | `resource` | Behavior when the engine reports blocking findings or is unreachable. |
| `sdlc.localEngine.dockerImage` | string | `"ghcr.io/sdlc-governance/engine:latest"` | `machine-overridable` | Docker image used when sdlc.localEngine.runtime is set to docker. |
| `sdlc.localEngine.executable` | string | `"python"` | `machine-overridable` | Python/uvicorn executable used to spawn the local FastAPI sidecar. |
| `sdlc.localEngine.runtime` | `process` / `docker` | `"process"` | `machine-overridable` | How to launch the local engine sidecar in local mode. |
| `sdlc.mtls.certPath` | string | `""` | `machine-overridable` | Path to the client certificate PEM for Model B / server mTLS authentication. |
| `sdlc.mtls.keyPath` | string | `""` | `machine-overridable` | Path to the client private key PEM for Model B / server mTLS authentication. |
| `sdlc.telemetry.enabled` | boolean | `false` | `application` | Opt-in anonymized usage telemetry (OFF by default; respects VS Code global telemetry and never transmits code). |
