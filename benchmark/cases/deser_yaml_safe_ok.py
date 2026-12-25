"""SafeLoader 只构造基本类型。"""
import yaml
from flask import request

def view():
    return {"config": yaml.load(request.data, Loader=yaml.SafeLoader)}
