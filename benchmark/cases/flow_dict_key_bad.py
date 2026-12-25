"""污点经过字典的某个键。"""
import os
from flask import request

def view():
    opts = {"cmd": request.args["cmd"], "cwd": "/tmp"}
    os.system(opts["cmd"])  # BUG: cmdi
