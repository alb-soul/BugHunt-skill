#!/usr/bin/env python3
"""Shim kompatibilitas.

Skrip canonical ada di skills/bughunt-core/scripts/scope_check.py supaya ikut
terpasang oleh install.sh (folder scripts/ di root repo tidak ikut terpasang).
Pemakaian sama: python3 scripts/scope_check.py <target-dir> <host|url> [--json]
"""

import os
import runpy

runpy.run_path(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skills", "bughunt-core", "scripts", "scope_check.py"),
    run_name="__main__",
)
