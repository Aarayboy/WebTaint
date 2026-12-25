"""参数列表形式，不经过 shell。"""
import subprocess
from flask import request

def view():
    subprocess.run(["ping", "-c", "1", request.args["host"]])
