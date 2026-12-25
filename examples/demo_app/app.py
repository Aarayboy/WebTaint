"""演示用的漏洞程序，请勿部署。"""

import shlex
import subprocess

from flask import Flask, abort, request

from db import find_user, find_user_safely

app = Flask(__name__)
FORMATS = ("png", "jpg")


@app.route("/user")
def user():
    name = request.args.get("name", "")
    return {"rows": find_user(name)}


@app.route("/user/safe")
def user_safe():
    name = request.args.get("name", "")
    return {"rows": find_user_safely(name)}


@app.route("/ping/<host>")
def ping(host):
    subprocess.run(f"ping -c 1 {host}", shell=True)
    return {"ok": True}


@app.route("/ping/safe/<host>")
def ping_safe(host):
    subprocess.run(f"ping -c 1 {shlex.quote(host)}", shell=True)
    return {"ok": True}


@app.route("/convert")
def convert():
    fmt = request.args["fmt"]
    if fmt not in FORMATS:
        abort(400)
    subprocess.run("convert in.bmp out." + fmt, shell=True)
    return {"ok": True}
