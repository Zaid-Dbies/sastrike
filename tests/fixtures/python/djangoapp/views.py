"""Fixture Django views for the python-ast indexer / frameworks tests. Not runnable / not real."""

from django.db import connection
from django.http import HttpResponse
from django.views import View


def user_detail(request, user_id):
    """Vulnerable: string-concatenated SQL passed to cursor.execute."""
    cur = connection.cursor()
    cur.execute("SELECT * FROM auth_user WHERE id = " + user_id)
    return HttpResponse("ok")


def search(request):
    """Vulnerable-shaped source: request.GET read directly (no sink here, just a source occurrence)."""
    q = request.GET.get("q")
    return HttpResponse(q)


class ProfileView(View):
    def get(self, request, pk):
        return HttpResponse("profile")
