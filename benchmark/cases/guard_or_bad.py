"""条件是“或”，成立时不能说明输入安全。"""
import os
from flask import request

def view(debug):
    pid = request.args["pid"]
    if pid.isdigit() or debug:
        os.system("ps -p " + pid)  # BUG: cmdi
