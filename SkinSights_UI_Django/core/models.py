from django.db import models
from django.utils import timezone


class DetectionLog(models.Model):
    log_id = models.AutoField(primary_key=True)
    user = models.ForeignKey(
        "User",
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="detection_logs",
    )
    patient_name = models.CharField(max_length=150, blank=True, default="")
    image_path = models.CharField(max_length=255)
    predicted_diseases = models.CharField(max_length=100)
    confidence_score = models.DecimalField(max_digits=5, decimal_places=4)
    log_timestamp = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "detection_log"
        ordering = ["-log_timestamp"]

    def __str__(self):
        return f"#{self.log_id} - {self.predicted_diseases}"


class ScanRecord(models.Model):
    label = models.CharField(max_length=100)
    confidence = models.FloatField()
    source_mode = models.CharField(max_length=32)  # GALLERY or CAPTURED_CAMERA
    is_skin_detected = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)


class UserType(models.Model):
    user_type_id = models.AutoField(primary_key=True)
    user_type_name = models.CharField(max_length=25)

    class Meta:
        db_table = "user_type"

    def __str__(self):
        return self.user_type_name


class UserStatus(models.Model):
    user_status_id = models.AutoField(primary_key=True)
    status_name = models.CharField(max_length=50, unique=True)

    class Meta:
        db_table = "user_status"

    def __str__(self):
        return self.status_name


class User(models.Model):
    user_id = models.AutoField(primary_key=True)
    user_type = models.ForeignKey(
        UserType,
        on_delete=models.DO_NOTHING,
        db_column="user_type_id",
        default=2,
    )
    user_status_id = models.IntegerField(default=1)
    user_username = models.CharField(max_length=25, unique=True)
    user_password = models.CharField(max_length=255)
    user_created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "user"

    def __str__(self):
        return self.user_username

    @property
    def is_admin(self):
        return self.user_type_id == 1


class UserProfile(models.Model):
    profile_id = models.AutoField(primary_key=True)
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="profile",
    )
    first_name = models.CharField(max_length=50)
    last_name = models.CharField(max_length=50)
    email = models.CharField(max_length=100, unique=True)

    class Meta:
        db_table = "user_profile"

    def __str__(self):
        return f"{self.first_name} {self.last_name} ({self.email})"


class PasswordResetToken(models.Model):
    token_id = models.AutoField(primary_key=True)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="reset_tokens",
    )
    token_hash = models.CharField(max_length=255, blank=True, default="")
    otp_code = models.CharField(max_length=10)
    expires_at = models.DateTimeField()
    is_used = models.BooleanField(default=False)

    class Meta:
        db_table = "password_reset_token"


class AuditLog(models.Model):
    audit_id = models.AutoField(primary_key=True)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="audit_logs",
    )
    action_perform = models.CharField(max_length=255)
    audit_timestamp = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "audit_log"
        ordering = ["-audit_id"]


class UserSession(models.Model):
    session_id = models.AutoField(primary_key=True)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="sessions",
    )
    ip_address = models.CharField(max_length=45)
    user_agent = models.CharField(max_length=255)

    class Meta:
        db_table = "user_session"


class OAuthProvider(models.Model):
    oauth_id = models.AutoField(primary_key=True)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="oauth_providers",
    )
    provider_name = models.CharField(max_length=50)
    provider_user_id = models.CharField(max_length=255)

    class Meta:
        db_table = "oauth_provider"


class UserTwoFactor(models.Model):
    two_factor_id = models.AutoField(primary_key=True)
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        db_column="user_id",
        related_name="two_factor",
    )
    secret_key = models.CharField(max_length=255)
    backup_codes = models.TextField(blank=True, null=True)
    is_enabled = models.BooleanField(default=False)

    class Meta:
        db_table = "user_two_factor"