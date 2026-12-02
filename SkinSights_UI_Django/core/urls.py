from django.urls import path
from . import views
from .views import create_scan_record

urlpatterns = [
    path("", views.login_view, name="home"),
    path("login/", views.login_view, name="login"),
    path("login/process/", views.login_view, name="login_process"),
    path("logout/", views.logout_view, name="logout"),
    path("register/", views.register_view, name="register"),
    path("forgot-password/", views.forgot_password_view, name="forgot_password"),
    path("reset-password/", views.reset_password_view, name="reset_password"),
    path("dashboard/", views.dashboard_view, name="dashboard"),
    path("admin-panel/", views.admin_panel_view, name="admin_panel"),
    path("manage-records/", views.manage_records_view, name="manage_records"),
    path("user-management/", views.user_management_view, name="user_management"),
    path("change-password/", views.change_password_view, name="change_password"),
    path("api/scans/", create_scan_record, name="create_scan_record"),
]
