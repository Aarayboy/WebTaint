"""同一个函数被两处调用，只有一处带污点，且带污点的结果没有被使用。"""
import os
from flask import request

def identity(x):
    return x

def view():
    note = identity(request.args["note"])
    cmd = identity("uptime")
    os.system(cmd)
    return {"note": note}
