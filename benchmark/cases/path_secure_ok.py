"""secure_filename 去掉了目录部分。"""
import os
from flask import request
from werkzeug.utils import secure_filename

def view():
    name = secure_filename(request.args["file"])
    with open(os.path.join("uploads", name)) as f:
        return {"content": f.read()}
