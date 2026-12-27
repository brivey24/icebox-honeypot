"""Reads settings.toml (safe to share) and .env (your secret key, never shared)."""
import os
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load():
    with open(ROOT / "settings.toml", "rb") as f:
        settings = tomllib.load(f)
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            key, eq, value = line.partition("=")
            if eq and not line.lstrip().startswith("#") and value.strip():
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
    return settings
