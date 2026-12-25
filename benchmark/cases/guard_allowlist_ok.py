"""白名单校验，不通过则终止请求。"""
import os
from flask import abort, request

FORMATS = ("png", "jpg")

def view():
    fmt = request.args["fmt"]
    if fmt not in FORMATS:
        abort(400)
    os.system("convert in.bmp out." + fmt)
