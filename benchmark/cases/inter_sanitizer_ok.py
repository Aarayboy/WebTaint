"""自己封装的净化函数。"""
import os
import shlex
from flask import request

def clean(text):
    return shlex.quote(text.strip())

def view():
    os.system("ping " + clean(request.args["host"]))
