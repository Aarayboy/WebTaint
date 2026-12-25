"""literal_eval 只接受字面量。"""
import ast
from flask import request

def view():
    return {"result": ast.literal_eval(request.args["expr"])}
