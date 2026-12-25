"""返回 JSON，不会被当作 HTML。"""
from flask import Flask, jsonify, request

app = Flask(__name__)

@app.route("/hello")
def hello():
    return jsonify(name=request.args.get("name", ""))
