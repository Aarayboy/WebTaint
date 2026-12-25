"""字符串拼接 SQL。"""
import sqlite3
from flask import request

def view():
    uid = request.args["id"]
    sql = "SELECT * FROM user WHERE id=" + uid
    sqlite3.connect("a.db").execute(sql)  # BUG: sqli
