from django.contrib import admin
from .models import User, DetectionLog, AuditLog

admin.site.register(User)
admin.site.register(DetectionLog)
admin.site.register(AuditLog)
# Register your models here.
