"""经过对象的方法调用。"""
import sqlite3
from flask import request

class UserDao:
    def _build(self, name):
        return "SELECT * FROM user WHERE name='" + name + "'"

    def find(self, name):
        return sqlite3.connect("a.db").execute(self._build(name))  # BUG: sqli

def view():
    dao = UserDao()
    dao.find(request.args["name"])
