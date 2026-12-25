"""使用的是没有污点的键。"""
import os
from flask import request

def view():
    opts = {"cmd": "ls", "note": request.args["note"]}
    os.system(opts["cmd"])
