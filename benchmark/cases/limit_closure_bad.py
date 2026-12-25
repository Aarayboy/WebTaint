"""内层函数使用外层函数的变量。"""
import os
from flask import request

def view():
    cmd = request.args["cmd"]

    def run():
        os.system(cmd)  # BUG: cmdi

    run()
