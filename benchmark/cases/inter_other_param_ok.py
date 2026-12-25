"""污点传给了不会流到危险函数的形参。"""
import os
from flask import request

def run(cmd, label):
    print(label)
    os.system(cmd)

def view():
    run("uptime", request.args["label"])
