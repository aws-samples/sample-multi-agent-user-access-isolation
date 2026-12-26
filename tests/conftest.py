"""The tests read files that are generated from data/ and not kept in git."""
import subprocess
import sys
from pathlib import Path

subprocess.run([sys.executable, str(Path(__file__).resolve().parent.parent / "scripts/prepare_assets.py")], check=True)
