"""Generate `schemas/dataflow.schema.json` from the Pydantic v2 models."""

from __future__ import annotations

from dpia_as_code.loader import export_json_schema
from dpia_as_code.paths import get_repo_root


def main() -> None:
    target = get_repo_root() / "schemas" / "dataflow.schema.json"
    export_json_schema(target)
    print(f"Exported JSON Schema to {target}")


if __name__ == "__main__":
    main()
