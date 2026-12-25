"""经过递归函数。"""
import os
from flask import request

def repeat(text, n):
    if n == 0:
        return text
    return repeat(text + " ", n - 1)

def view():
    os.system(repeat(request.args["cmd"], 3))  # BUG: cmdi
