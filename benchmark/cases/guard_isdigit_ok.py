"""只有全是数字时才使用。"""
import os
from flask import request

def view():
    pid = request.args["pid"]
    if pid and pid.isdigit():
        os.system("ps -p " + pid)
