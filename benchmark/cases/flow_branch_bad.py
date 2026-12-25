"""只有一个分支做了转义。"""
import os
import shlex
from flask import request

def view(quick):
    host = request.args["host"]
    if quick:
        host = shlex.quote(host)
    os.system("ping " + host)  # BUG: cmdi
