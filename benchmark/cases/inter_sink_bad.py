"""危险函数在被调函数里。"""
import os
from flask import request

def ping(host, count=1):
    os.system(f"ping -c {count} {host}")  # BUG: cmdi

def view():
    ping(request.args["host"])
