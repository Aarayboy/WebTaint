"""str.format 拼接后交给 os.system。"""
import os
from flask import request

def view():
    cmd = "tar czf backup.tgz {}".format(request.json["dir"])
    os.system(cmd)  # BUG: cmdi
