"""拼接的内容都是程序里的常量。"""
import sqlite3

TABLE = "user"

def view():
    sql = "SELECT * FROM " + TABLE + " WHERE active = 1"
    sqlite3.connect("a.db").execute(sql)
