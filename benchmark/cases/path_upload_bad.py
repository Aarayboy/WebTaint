"""直接使用上传时的文件名。"""
from flask import request

def view():
    f = request.files["file"]
    f.save("uploads/" + f.filename)  # BUG: path
    return {"ok": True}
