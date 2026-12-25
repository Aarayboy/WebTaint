"""污点经过列表的 append 和 join。"""
import os
from flask import request

def view():
    parts = ["ping"]
    parts.append(request.args["host"])
    os.system(" ".join(parts))  # BUG: cmdi
