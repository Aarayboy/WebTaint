"""Django ORM 会自动绑定参数。"""
from .models import User

def view(request):
    return User.objects.filter(name=request.GET["name"])
