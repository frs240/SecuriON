"""Fixture: the same operations done safely. Must produce no findings."""

import sqlite3
import subprocess


def get_user(conn: sqlite3.Connection, user_id: str):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def run_command(user_input: str):
    return subprocess.run(["echo", user_input], shell=False, check=False)


SQL = "SELECT * FROM orders WHERE owner = ?"


def orders(conn, owner):
    cursor = conn.cursor()
    cursor.execute(SQL, (owner,))
    return cursor.fetchall()
