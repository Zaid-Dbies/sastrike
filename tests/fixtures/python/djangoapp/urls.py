"""Fixture Django urls for the python-ast indexer / frameworks tests. Not runnable / not real."""

from django.urls import path

from . import views

urlpatterns = [
    path("users/<int:user_id>/", views.user_detail, name="user-detail"),
    path("search/", views.search, name="search"),
    path("profile/<int:pk>/", views.ProfileView.as_view(), name="profile"),
]
