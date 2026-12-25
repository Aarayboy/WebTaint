"""用 shlex.quote 转义。"""
import shlex
import subprocess
from flask import request

def view():
    host = shlex.quote(request.args["host"])
    subprocess.run("ping -c 1 " + host, shell=True)
