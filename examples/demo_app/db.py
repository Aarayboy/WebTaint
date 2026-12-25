import sqlite3


def connect():
    return sqlite3.connect("demo.db")


def find_user(name):
    sql = "SELECT * FROM users WHERE name = '" + name + "'"
    return connect().execute(sql).fetchall()


def find_user_safely(name):
    return connect().execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
