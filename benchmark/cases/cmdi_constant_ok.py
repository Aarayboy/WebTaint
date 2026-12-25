"""shell=True，但命令是常量。"""
import subprocess

def view():
    subprocess.run("df -h | tail -n 1", shell=True)
