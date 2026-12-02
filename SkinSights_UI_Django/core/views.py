import json
import random
from datetime import timedelta
from functools import wraps

from django.conf import settings
from django.core.files.storage import default_storage
from django.core.mail import send_mail
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .auth_utils import hash_user_password, verify_user_password
from .forms import (
    ChangePasswordForm,
    CreateUserForm,
    ForgotPasswordForm,
    LoginForm,
    ResetPasswordForm,
)
from .models import (
    AuditLog,
    DetectionLog,
    PasswordResetToken,
    ScanRecord,
    User,
    UserProfile,
    UserSession,
    UserStatus,
    UserType,
)


def get_current_user(request):
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return User.objects.filter(pk=user_id).first()


def session_login_required(view_func):
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        user = get_current_user(request)
        if not user:
            return redirect("login")
        request.current_user = user
        request.is_admin = user.user_type_id == 1
        return view_func(request, *args, **kwargs)

    return _wrapped


def admin_required(view_func):
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        user = get_current_user(request)
        if not user:
            return redirect("login")
        if user.user_type_id != 1:
            return redirect("/dashboard/?error=unauthorized")
        request.current_user = user
        request.is_admin = True
        return view_func(request, *args, **kwargs)

    return _wrapped


def _base_nav_context(request):
    user = getattr(request, "current_user", None) or get_current_user(request)
    is_admin = bool(user and user.user_type_id == 1)
    return {
        "current_user": user,
        "username": user.user_username if user else "User",
        "is_admin": is_admin,
        "active_nav": request.resolver_match.url_name if request.resolver_match else "",
    }


def _save_uploaded_scan_image(image_file):
    if not image_file:
        return ""
    saved_path = default_storage.save(f"scans/{image_file.name}", image_file)
    media_prefix = settings.MEDIA_URL.rstrip("/")
    return f"{media_prefix}/{saved_path.lstrip('/')}"


@csrf_exempt
@require_POST
def create_scan_record(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        record = ScanRecord.objects.create(
            label=data["label"],
            confidence=float(data["confidence"]),
            source_mode=data.get("source_mode", "CAPTURED_CAMERA"),
            is_skin_detected=bool(data.get("is_skin_detected", True)),
        )
        return JsonResponse({"status": "ok", "id": record.id}, status=201)
    except Exception as e:
        return JsonResponse({"status": "error", "message": str(e)}, status=400)


def login_view(request):
    error = ""
    error_code = request.GET.get("error", "")
    error_map = {
        "emptyfields": "Please fill in all fields.",
        "inactiveaccount": "Account is not active.",
        "invalidcredentials": "Invalid username or password.",
        "sqlerror": "A database error occurred.",
    }
    if error_code in error_map:
        error = error_map[error_code]

    if request.method == "POST":
        form = LoginForm(request.POST)
        if not form.is_valid():
            error = "Please fill in all fields."
        else:
            username = form.cleaned_data["username"].strip()
            password = form.cleaned_data["password"].strip()
            user = User.objects.filter(user_username=username).first()

            if not user:
                error = "Username not found."
            elif not verify_user_password(password, user.user_password):
                error = "Invalid password."
            elif user.user_status_id != 1:
                error = "Account is not active."
            else:
                request.session["user_id"] = user.user_id
                request.session["username"] = user.user_username
                request.session["user_type_id"] = user.user_type_id

                AuditLog.objects.create(
                    user=user,
                    action_perform="User logged in successfully.",
                )
                UserSession.objects.create(
                    user=user,
                    ip_address=request.META.get("REMOTE_ADDR", ""),
                    user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
                )

                if user.user_type_id == 1:
                    return redirect("admin_panel")
                return redirect("dashboard")

    return render(request, "core/login.html", {"error": error})


def logout_view(request):
    request.session.flush()
    return redirect("login")


def register_view(request):
    user = get_current_user(request)
    if user and user.user_type_id == 1:
        return redirect("user_management")
    return redirect("login")


def forgot_password_view(request):
    message = ""
    error = ""

    if request.method == "POST":
        form = ForgotPasswordForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data["email"].strip()
            profile = UserProfile.objects.select_related("user").filter(email=email).first()
            if profile:
                otp = f"{random.randint(100000, 999999):06d}"
                expires_at = timezone.now() + timedelta(minutes=15)
                token_obj = PasswordResetToken.objects.create(
                    user=profile.user,
                    otp_code=otp,
                    expires_at=expires_at,
                    is_used=False,
                )
                try:
                    send_mail(
                        subject="SkinSights Password Recovery OTP",
                        message=(
                            f"Hello {profile.first_name or profile.user.user_username},\n\n"
                            f"Your one-time password (OTP) for resetting your SkinSights password is: {otp}\n\n"
                            f"This code expires in 15 minutes. If you did not request this, please ignore this email."
                        ),
                        from_email=settings.DEFAULT_FROM_EMAIL,
                        recipient_list=[email],
                        fail_silently=False,
                    )
                    message = "A 6-digit OTP code has been sent to your Gmail address (expires in 15 mins)."
                except Exception as exc:
                    token_obj.delete()
                    error = f"Unable to send OTP email right now: {exc}"
            else:
                error = "No account found associated with that email address."
        else:
            error = "Please enter a valid email address."

    return render(request, "core/forgot_password.html", {"message": message, "error": error})


def reset_password_view(request):
    error = ""
    success = ""

    if request.method == "POST":
        form = ResetPasswordForm(request.POST)
        if not form.is_valid():
            if "confirm_password" in form.errors:
                error = "Passwords do not match."
            else:
                error = "Please fill in all fields."
        else:
            otp_code = form.cleaned_data["otp_code"].strip()
            new_password = form.cleaned_data["new_password"]

            token_obj = (
                PasswordResetToken.objects.select_related("user")
                .filter(otp_code=otp_code)
                .order_by("-token_id")
                .first()
            )
            if not token_obj:
                error = "Invalid OTP verification code."
            elif token_obj.is_used:
                error = "This OTP code has already been used."
            elif timezone.now() > token_obj.expires_at:
                error = "This OTP code has expired."
            else:
                try:
                    with transaction.atomic():
                        user = token_obj.user
                        user.user_password = hash_user_password(new_password)
                        user.save(update_fields=["user_password"])

                        PasswordResetToken.objects.filter(otp_code=otp_code).update(is_used=True)
                        AuditLog.objects.create(
                            user=user,
                            action_perform="Password reset completed via OTP.",
                        )
                    success = "Password reset successful! You can now log in."
                except Exception as exc:
                    error = f"Failed to reset password: {exc}"

    return render(request, "core/reset_password.html", {"error": error, "success": success})


@session_login_required
def dashboard_view(request):
    user = request.current_user
    is_admin = request.is_admin

    if is_admin:
        records_qs = DetectionLog.objects.select_related("user").order_by("-log_timestamp")
    else:
        records_qs = DetectionLog.objects.filter(user=user).order_by("-log_timestamp")

    total_records = records_qs.count()
    high_confidence_count = records_qs.filter(confidence_score__gte=0.80).count()

    disease_counts = {}
    for item in records_qs.values_list("predicted_diseases", flat=True):
        label = (item or "Unspecified").strip()
        disease_counts[label] = disease_counts.get(label, 0) + 1

    disease_breakdown = [
        {
            "name": name,
            "count": count,
            "percentage": round((count / total_records) * 100, 1) if total_records else 0,
        }
        for name, count in sorted(disease_counts.items(), key=lambda x: x[1], reverse=True)
    ]

    recent_records = [
        {
            "log_id": r.log_id,
            "user_username": r.user.user_username if r.user else "Unknown",
            "predicted_diseases": r.predicted_diseases,
            "confidence_pct": f"{float(r.confidence_score) * 100:g}%",
            "log_timestamp": r.log_timestamp,
        }
        for r in records_qs[:5]
    ]

    total_users = User.objects.count() if is_admin else None
    recent_audit_logs = list(AuditLog.objects.select_related("user").order_by("-audit_id")[:5]) if is_admin else []

    ctx = _base_nav_context(request)
    ctx.update({
        "total_records": total_records,
        "high_confidence_count": high_confidence_count,
        "total_users": total_users,
        "disease_breakdown": disease_breakdown,
        "recent_records": recent_records,
        "recent_audit_logs": recent_audit_logs,
    })
    return render(request, "core/dashboard.html", ctx)


@session_login_required
def manage_records_view(request):
    success = ""
    error = ""
    search = request.GET.get("search", "").strip()
    user = request.current_user
    is_admin = request.is_admin

    if request.method == "POST":
        action = request.POST.get("action", "")

        if action == "create":
            patient_name = request.POST.get("patient_name", "").strip()
            predicted_diseases = request.POST.get("predicted_diseases", "").strip()
            raw_confidence = request.POST.get("confidence_score", "").strip()
            image_file = request.FILES.get("image_file")

            try:
                confidence_val = float(raw_confidence)
                if not patient_name or not predicted_diseases or not (0.0 <= confidence_val <= 1.0):
                    error = "Please provide a valid patient name, disease, and confidence score (0.0000 - 1.0000)."
                elif not image_file:
                    error = "Please upload or drag-and-drop a skin image."
                else:
                    saved_image_url = _save_uploaded_scan_image(image_file)
                    DetectionLog.objects.create(
                        user=user,
                        patient_name=patient_name,
                        predicted_diseases=predicted_diseases,
                        confidence_score=round(confidence_val, 4),
                        image_path=saved_image_url,
                    )
                    success = "Diagnostic record added successfully."
            except ValueError:
                error = "Confidence score must be a valid number between 0 and 1."

        elif action == "update":
            log_id = request.POST.get("log_id")
            patient_name = request.POST.get("patient_name", "").strip()
            predicted_diseases = request.POST.get("predicted_diseases", "").strip()
            raw_confidence = request.POST.get("confidence_score", "").strip()
            image_file = request.FILES.get("image_file")

            if log_id:
                qs = DetectionLog.objects.filter(pk=log_id)
                if not is_admin:
                    qs = qs.filter(user=user)
                record = qs.first()
                if record:
                    try:
                        confidence_val = float(raw_confidence)
                        if not patient_name or not predicted_diseases or not (0.0 <= confidence_val <= 1.0):
                            error = "Please provide a valid patient name, disease, and confidence score (0.0000 - 1.0000)."
                        else:
                            record.patient_name = patient_name
                            record.predicted_diseases = predicted_diseases
                            record.confidence_score = round(confidence_val, 4)
                            if image_file:
                                record.image_path = _save_uploaded_scan_image(image_file)
                            record.save()
                            success = "Record updated successfully."
                    except ValueError:
                        error = "Confidence score must be a valid number between 0 and 1."
                else:
                    error = "Record not found or unauthorized."
            else:
                error = "Invalid record selected for update."

        elif action == "delete":
            log_id = request.POST.get("log_id")
            if log_id:
                qs = DetectionLog.objects.filter(pk=log_id)
                if not is_admin:
                    qs = qs.filter(user=user)
                deleted_count, _ = qs.delete()
                if deleted_count:
                    success = "Record deleted successfully."
                else:
                    error = "Record not found or unauthorized."

    if is_admin:
        records_qs = DetectionLog.objects.select_related("user").order_by("-log_timestamp")
        if search:
            records_qs = records_qs.filter(
                Q(patient_name__icontains=search)
                | Q(predicted_diseases__icontains=search)
                | Q(user__user_username__icontains=search)
            )
    else:
        records_qs = DetectionLog.objects.filter(user=user).order_by("-log_timestamp")
        if search:
            records_qs = records_qs.filter(
                Q(patient_name__icontains=search) | Q(predicted_diseases__icontains=search)
            )

    records_list = [
        {
            "log_id": r.log_id,
            "user_username": r.user.user_username if r.user else "Unknown",
            "patient_name": r.patient_name,
            "predicted_diseases": r.predicted_diseases,
            "confidence_score": r.confidence_score,
            "confidence_pct": f"{float(r.confidence_score) * 100:g}%",
            "image_path": r.image_path,
            "log_timestamp": r.log_timestamp,
        }
        for r in records_qs
    ]

    paginator = Paginator(records_list, 10)
    page_obj = paginator.get_page(request.GET.get("page"))

    ctx = _base_nav_context(request)
    ctx.update({
        "success": success,
        "error": error,
        "search": search,
        "records": page_obj.object_list,
        "page_obj": page_obj,
    })
    return render(request, "core/manage_records.html", ctx)


@session_login_required
def change_password_view(request):
    success = ""
    error = ""
    user = request.current_user

    if request.method == "POST":
        form = ChangePasswordForm(request.POST)
        if not form.is_valid():
            if "confirm_password" in form.errors:
                error = "New passwords do not match."
            else:
                error = "Please fill in all password fields."
        else:
            current_pwd = form.cleaned_data["current_password"]
            new_pwd = form.cleaned_data["new_password"]
            if verify_user_password(current_pwd, user.user_password):
                user.user_password = hash_user_password(new_pwd)
                user.save(update_fields=["user_password"])
                success = "Password updated successfully."
            else:
                error = "Incorrect current password."

    ctx = _base_nav_context(request)
    ctx.update({"success": success, "error": error})
    return render(request, "core/change_password.html", ctx)


@admin_required
def admin_panel_view(request):
    search = request.GET.get("search", "").strip()
    type_map = {t.user_type_id: t.user_type_name for t in UserType.objects.all()}
    status_map = {s.user_status_id: s.status_name for s in UserStatus.objects.all()}

    users_qs = User.objects.order_by("-user_id")
    if search:
        matching_type_ids = [
            tid for tid, name in type_map.items() if search.lower() in name.lower()
        ]
        users_qs = users_qs.filter(
            Q(user_username__icontains=search) | Q(user_type_id__in=matching_type_ids)
        )

    users_data = [
        {
            "user_id": u.user_id,
            "user_username": u.user_username,
            "user_type_name": type_map.get(u.user_type_id, "User"),
            "status_name": status_map.get(u.user_status_id, "Active"),
            "user_created_at": u.user_created_at,
        }
        for u in users_qs
    ]

    paginator = Paginator(users_data, 10)
    page_obj = paginator.get_page(request.GET.get("page"))

    audit_logs = list(AuditLog.objects.order_by("-audit_id")[:20])

    ctx = _base_nav_context(request)
    ctx.update({
        "search": search,
        "users": page_obj.object_list,
        "page_obj": page_obj,
        "audit_logs": audit_logs,
    })
    return render(request, "core/admin_panel.html", ctx)


@admin_required
def user_management_view(request):
    success = ""
    error = ""

    if request.method == "POST":
        action = request.POST.get("action", "")

        if action == "create_user":
            form = CreateUserForm(request.POST)
            if form.is_valid():
                new_username = form.cleaned_data["username"].strip()
                raw_password = form.cleaned_data["password"]
                new_role = form.cleaned_data["user_type_id"]
                new_status = form.cleaned_data["user_status_id"]

                if User.objects.filter(user_username=new_username).exists():
                    error = "Username already exists."
                else:
                    User.objects.create(
                        user_username=new_username,
                        user_password=hash_user_password(raw_password),
                        user_type_id=new_role,
                        user_status_id=new_status,
                    )
                    success = "User account created successfully."
            else:
                error = "Please fill in all required fields."

        elif action == "update_user":
            target_id = request.POST.get("user_id")
            target_username = request.POST.get("user_username", "").strip()
            target_role = int(request.POST.get("user_type_id") or 1)
            target_status = int(request.POST.get("user_status_id") or 1)
            target_password = request.POST.get("user_password", "")

            if not target_username:
                error = "Username cannot be empty."
            elif User.objects.filter(user_username=target_username).exclude(pk=target_id).exists():
                error = "Username is already taken by another account."
            else:
                target_user = get_object_or_404(User, pk=target_id)
                target_user.user_username = target_username
                target_user.user_type_id = target_role
                target_user.user_status_id = target_status
                if target_password:
                    target_user.user_password = hash_user_password(target_password)
                target_user.save()
                success = "User account updated successfully."

    roles = list(UserType.objects.all())
    db_statuses = list(UserStatus.objects.all())
    if db_statuses:
        statuses = [{"id": s.user_status_id, "name": s.status_name} for s in db_statuses]
    else:
        statuses = [
            {"id": 1, "name": "Active"},
            {"id": 2, "name": "Inactive"},
        ]

    all_users = list(User.objects.order_by("user_id"))
    paginator = Paginator(all_users, 10)
    page_obj = paginator.get_page(request.GET.get("page"))

    ctx = _base_nav_context(request)
    ctx.update({
        "success": success,
        "error": error,
        "roles": roles,
        "statuses": statuses,
        "users_list": page_obj.object_list,
        "page_obj": page_obj,
    })
    return render(request, "core/user_management.html", ctx)