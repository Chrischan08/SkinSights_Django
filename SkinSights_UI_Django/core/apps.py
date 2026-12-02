from django.apps import AppConfig
from django.db.models.signals import post_migrate


def seed_default_lookups(sender, **kwargs):
    from core.models import UserType, UserStatus

    UserType.objects.get_or_create(user_type_id=1, defaults={"user_type_name": "Admin"})
    UserType.objects.get_or_create(user_type_id=2, defaults={"user_type_name": "User"})

    UserStatus.objects.get_or_create(user_status_id=1, defaults={"status_name": "Active"})
    UserStatus.objects.get_or_create(user_status_id=2, defaults={"status_name": "Inactive"})


class CoreConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "core"

    def ready(self):
        post_migrate.connect(seed_default_lookups, sender=self)