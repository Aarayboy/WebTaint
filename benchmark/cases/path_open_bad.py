"""用用户输入拼接文件路径。"""
import os
from flask import request

def view():
    name = os.path.join("uploads", request.args["file"])
    with open(name) as f:  # BUG: path
        return {"content": f.read()}
