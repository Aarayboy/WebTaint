"""用正则表达式校验，工具不理解正则的含义。"""
import os
import re
from flask import abort, request

def view():
    host = request.args["host"]
    if not re.fullmatch(r"[a-z0-9.]+", host):
        abort(400)
    os.system("ping " + host)
