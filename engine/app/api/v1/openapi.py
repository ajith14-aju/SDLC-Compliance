"""Export and verify the OpenAPI 3.1 contract for the IDE client. @req REQ-017"""

from __future__ import annotations

import json
from pathlib import Path

from app.main import create_app

DEFAULT_OPENAPI_PATH = Path(__file__).resolve().parents[4] / "docs" / "openapi.json"


def build_openapi_document() -> dict[str, object]:
    """Build the OpenAPI 3.1 schema dict from the FastAPI application."""
    application = create_app()
    schema: dict[str, object] = application.openapi()
    return schema


def export_openapi(output_path: Path = DEFAULT_OPENAPI_PATH) -> Path:
    """Write the OpenAPI 3.1 contract to docs/openapi.json."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    schema = build_openapi_document()
    output_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    return output_path


def main() -> None:
    """CLI entrypoint to regenerate docs/openapi.json."""
    path = export_openapi()
    print(f"Exported OpenAPI 3.1 contract to {path}")


if __name__ == "__main__":
    main()
