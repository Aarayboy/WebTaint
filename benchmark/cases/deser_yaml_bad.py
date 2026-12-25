"""yaml.load 使用了不安全的 Loader。"""
import yaml
from flask import request

def view():
    return {"config": yaml.load(request.data, Loader=yaml.Loader)}  # BUG: deser
