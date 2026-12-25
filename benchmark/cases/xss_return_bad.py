"""视图直接返回拼接的 HTML。"""
from flask import Flask, request

app = Flask(__name__)

@app.route("/hello")
def hello():
    return "<h1>Hello " + request.args.get("name", "") + "</h1>"  # BUG: xss
