"""污点变量在使用前被常量覆盖。"""
import os
from flask import request

def view():
    cmd = request.args["cmd"]
    print("requested:", cmd)
    cmd = "uptime"
    os.system(cmd)
