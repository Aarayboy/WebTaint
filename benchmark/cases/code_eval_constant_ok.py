"""eval 的内容来自程序内部的常量表。"""
OPS = {"double": "x * 2", "square": "x * x"}

def compute(x):
    return eval(OPS["double"], {"x": x})
