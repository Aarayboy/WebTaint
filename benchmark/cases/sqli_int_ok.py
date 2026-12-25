"""转换成整数之后再拼接。"""
import sqlite3
from flask import request

def view():
    uid = int(request.args["id"])
    sqlite3.connect("a.db").execute("SELECT * FROM user WHERE id=%d" % uid)
