"""通过别名修改容器，需要指针分析。"""
import os
from flask import request

def view():
    opts = {}
    alias = opts
    alias["cmd"] = request.args["cmd"]
    os.system(opts["cmd"])  # BUG: cmdi
