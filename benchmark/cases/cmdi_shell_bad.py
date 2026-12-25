"""shell=True 且拼接用户输入。"""
import subprocess
from flask import request

def view():
    host = request.args.get("host")
    subprocess.run("ping -c 1 " + host, shell=True)  # BUG: cmdi
