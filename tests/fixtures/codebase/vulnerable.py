"""Fixture: intentionally vulnerable. Used to prove detection, not shipped."""

import sqlite3
import subprocess


def get_user(conn: sqlite3.Connection, user_id: str):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return cursor.fetchone()


def run_command(user_input: str):
    return subprocess.run("echo " + user_input, shell=True, check=False)


SQL = "SELECT * FROM orders WHERE owner = %s"


def orders(conn, owner):
    cursor = conn.cursor()
    cursor.execute(SQL % owner)
    return cursor.fetchall()
