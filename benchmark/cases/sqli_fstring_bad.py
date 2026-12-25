"""f-string 拼接 SQL，来源是表单。"""
import sqlite3
from flask import request

def view():
    cur = sqlite3.connect("a.db").cursor()
    cur.execute(f"DELETE FROM post WHERE title = '{request.form.get('title')}'")  # BUG: sqli
