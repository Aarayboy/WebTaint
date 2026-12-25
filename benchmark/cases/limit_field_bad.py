"""污点存入对象字段，在另一个方法里使用。"""
import os
from flask import request

class Job:
    def __init__(self):
        self.cmd = request.args["cmd"]

    def run(self):
        os.system(self.cmd)  # BUG: cmdi

def view():
    job = Job()
    job.run()
