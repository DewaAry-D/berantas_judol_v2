"""Shared pytest configuration and fixtures."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Pastikan test suite selalu berjalan dengan endpoint & model Netra resmi
os.environ["NETRA_BASE_URL"] = "https://api.netraruntime.com/v1"
os.environ["NETRA_MODEL"] = "deepseek/deepseek-v4.1-flash:uncensored"
