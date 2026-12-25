"""HTML 转义不能防命令注入。"""
import html
import os
from flask import request

def view():
    host = html.escape(request.args["host"])
    os.system("ping -c 1 " + host)  # BUG: cmdi
