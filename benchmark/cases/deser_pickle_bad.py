"""反序列化 Cookie 内容。"""
import base64
import pickle
from flask import request

def view():
    raw = base64.b64decode(request.cookies["session"])
    return {"user": pickle.loads(raw)}  # BUG: deser
