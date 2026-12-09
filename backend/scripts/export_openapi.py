"""Export byte-identical OpenAPI 3.1 schema to backend/docs/openapi.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from pi_event_bus.api import create_app  # noqa: E402


def main() -> None:
    app = create_app()
    schema = app.openapi()
    out_path = BACKEND_DIR / "docs" / "openapi.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    out_path.write_bytes(rendered.encode("utf-8"))
    print(f"Exported OpenAPI schema ({len(rendered)} bytes) to {out_path.name}")


if __name__ == "__main__":
    main()
