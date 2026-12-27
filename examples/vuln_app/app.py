"""Intentionally vulnerable demo app for VibeGuard.

This file is fake/demo-only. Values are not real secrets.
It exists so `vibeguard scan examples/vuln_app` has something to catch.
"""

import os
import sqlite3
import subprocess
import hashlib

DEBUG = True
ADMIN_PASSWORD = "admin123"
JWT_SECRET = "secret"


def login(user: str, password: str) -> bool:
    # VG005: hardcoded credential comparison
    return user == "admin" and password == ADMIN_PASSWORD


def hash_password(password: str) -> str:
    # VG011: weak password hash
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def get_user(db_path: str, username: str):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # VG007: SQL built with string interpolation
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cur.execute(query)
    return cur.fetchall()


def run_report(name: str) -> str:
    # VG006: shell command injection sink
    return subprocess.check_output("cat reports/" + name, shell=True, text=True)


def debug_token(user_id: str) -> str:
    # VG008-style weak token logic (demo)
    return "token-" + user_id + "-" + JWT_SECRET
