#!/usr/bin/env python3
"""Build and validate tool cards. Same as the atlas-tool-card command; works without installing.

  python tools/build_tool_card.py init --out card.yaml
  python tools/build_tool_card.py compile card.yaml --out cards.json
  python tools/build_tool_card.py validate card.yaml
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from atlas_kg.tool_card_builder import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
