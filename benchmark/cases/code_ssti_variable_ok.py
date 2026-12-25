"""用户输入只作为模板变量。"""
from flask import render_template_string, request

def view():
    return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args["name"])
