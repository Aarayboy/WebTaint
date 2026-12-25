"""直接执行用户输入的表达式。"""
from flask import request

def view():
    return {"result": eval(request.args["expr"])}  # BUG: code
