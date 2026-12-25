"""污点源在被调函数里。"""
import os
from flask import request

def param(name):
    return request.args.get(name, "")

def view():
    os.system("ping " + param("host"))  # BUG: cmdi
