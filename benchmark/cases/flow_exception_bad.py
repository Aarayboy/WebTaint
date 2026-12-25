"""转义抛出异常时，变量仍是原始输入。"""
import os
import shlex
from flask import request

def view():
    host = request.args["host"]
    try:
        host = shlex.quote(host)
    except TypeError:
        pass
    os.system("ping " + host)  # BUG: cmdi
