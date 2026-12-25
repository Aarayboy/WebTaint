"""Django 的原始查询。"""
from .models import User

def view(request):
    name = request.GET["name"]
    return User.objects.raw("SELECT * FROM user WHERE name = '%s'" % name)  # BUG: sqli
