"""污点要经过多次循环才到达危险函数。"""
import os
from flask import request

def view():
    a = b = c = "ls"
    for _ in range(3):
        os.system(c)  # BUG: cmdi
        c = b
        b = a
        a = request.args["cmd"]
