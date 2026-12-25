"""危险函数在校验失败的分支里。"""
import os
from flask import request

def view():
    pid = request.args["pid"]
    if pid.isdigit():
        print("ok")
    else:
        os.system("pgrep " + pid)  # BUG: cmdi
