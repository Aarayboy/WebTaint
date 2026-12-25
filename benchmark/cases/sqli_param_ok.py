"""参数化查询。"""
import sqlite3
from flask import request

def view():
    uid = request.args["id"]
    sqlite3.connect("a.db").execute("SELECT * FROM user WHERE id=?", (uid,))
