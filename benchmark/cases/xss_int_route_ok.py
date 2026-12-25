"""int 转换器保证参数是整数。"""
from flask import Flask

app = Flask(__name__)

@app.route("/item/<int:item_id>")
def item(item_id):
    return f"<h1>Item {item_id}</h1>"
