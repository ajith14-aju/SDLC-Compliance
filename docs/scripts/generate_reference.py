"""Generate API reference from docs/openapi.json and settings reference from extension/package.json."""

from __future__ import annotations

import json
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]


def generate_api_reference() -> str:
    openapi = json.loads((_REPO_ROOT / "docs" / "openapi.json").read_text("utf-8"))
    info = openapi.get("info", {})
    lines = [
        "# Engine API Reference (Generated)",
        "",
        f"> Generated from `docs/openapi.json` (`{info.get('title', 'API')}` v`{info.get('version', '0.1.0')}`, OpenAPI `{openapi.get('openapi', '3.1.0')}`).",
        "",
        "## Authentication",
        "",
        "- **BearerAuth**: `Authorization: Bearer <token>`",
        "- **MutualTLS**: Verified mTLS client certificate (`X-Client-Cert-Verified`, `X-Client-Cert-Issuer`, `X-Client-Cert-Subject`, plus `X-Proxy-Attestation` in server/CI mode).",
        "",
        "## Endpoints",
        "",
        "| Method | Path | Summary | Responses |",
        "| --- | --- | --- | --- |",
    ]
    paths = openapi.get("paths", {})
    for path in sorted(paths):
        path_item = paths[path]
        for method in ("get", "post", "put", "patch", "delete"):
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            summary = str(op.get("summary") or op.get("operationId") or "").replace("|", "\\|")
            responses = ", ".join(sorted(str(k) for k in op.get("responses", {})))
            lines.append(f"| `{method.upper()}` | `{path}` | {summary} | `{responses}` |")
    lines.append("")
    return "\n".join(lines)


def generate_settings_reference() -> str:
    pkg = json.loads((_REPO_ROOT / "extension" / "package.json").read_text("utf-8"))
    props = pkg.get("contributes", {}).get("configuration", {}).get("properties", {})
    lines = [
        "# Extension Settings Reference (Generated)",
        "",
        f"> Generated from `extension/package.json` (`{pkg.get('name', 'council-sdlc')}` v`{pkg.get('version', '0.1.0')}`).",
        "",
        "| Setting | Type | Default | Scope | Description |",
        "| --- | --- | --- | --- | --- |",
    ]
    for key in sorted(props):
        meta = props[key]
        stype = meta.get("type", "string")
        if "enum" in meta:
            stype = " / ".join(f"`{v}`" for v in meta["enum"])
        default = json.dumps(meta.get("default", None))
        scope = meta.get("scope", "window")
        desc = str(meta.get("markdownDescription") or meta.get("description") or "").replace("\n", " ").replace("|", "\\|")
        lines.append(f"| `{key}` | {stype} | `{default}` | `{scope}` | {desc} |")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    ref_dir = _REPO_ROOT / "docs" / "reference"
    ref_dir.mkdir(parents=True, exist_ok=True)
    (ref_dir / "api.md").write_text(generate_api_reference(), encoding="utf-8")
    (ref_dir / "settings.md").write_text(generate_settings_reference(), encoding="utf-8")
    print("Generated docs/reference/api.md and docs/reference/settings.md")


if __name__ == "__main__":
    main()
