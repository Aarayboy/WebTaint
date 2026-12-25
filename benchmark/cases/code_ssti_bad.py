"""用户输入成为模板内容。"""
from flask import render_template_string, request

def view():
    page = "<h1>Hello " + request.args["name"] + "</h1>"
    return render_template_string(page)  # BUG: code
