"""Markup 会关闭自动转义。"""
from flask import render_template, request
from markupsafe import Markup

def view():
    bio = Markup("<p>" + request.form["bio"] + "</p>")  # BUG: xss
    return render_template("me.html", bio=bio)
