"""
SENTINEL Authentication Service

Enterprise-grade authentication and authorization service with JWT tokens,
role-based access control, and security best practices.
"""

import calendar
import ipaddress
import os
import secrets
import sys
import re
import uuid
import bcrypt
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    jwt_required,
    get_jwt_identity,
    verify_jwt_in_request,
    get_jwt,
)
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps
from typing import Any, Callable
import redis
import logging
from enum import Enum

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from observability import configure_logging
from metrics import init_metrics
from audit_logger import audit_log, AuditCategory, AuditLogError
from secret_crypto import decrypt
from _lib.net import bind_host
from _lib.tenancy import install_set_local_listener
from pydantic import ValidationError
from schemas import UserUpdateSchema

# Initialize Flask app
app = Flask(__name__)
CORS(
    app,
    resources={r"/api/*": {"origins": os.environ.get("CORS_ORIGINS", "*").split(",")}},
)
configure_logging(service_name="auth-service")
init_metrics(app, service_name="auth-service")

# Configuration with secure defaults
app.config["SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("JWT_SECRET_KEY environment variable is required for production")

app.config["JWT_SECRET_KEY"] = app.config["SECRET_KEY"]
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(
    hours=int(os.environ.get("JWT_ACCESS_EXPIRES_HOURS", "24"))
)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(
    days=int(os.environ.get("JWT_REFRESH_EXPIRES_DAYS", "30"))
)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL")
if not app.config["SQLALCHEMY_DATABASE_URI"]:
    raise RuntimeError("DATABASE_URL environment variable is required")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
_db_url = app.config.get("SQLALCHEMY_DATABASE_URI", "")
_is_sqlite = _db_url.startswith("sqlite")
if not _is_sqlite:
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "pool_size": int(os.environ.get("DB_POOL_SIZE", "10")),
        "pool_recycle": 3600,
        "pool_pre_ping": True,
    }
else:
    # For SQLite in-memory, use StaticPool so all code shares one connection.
    from sqlalchemy.pool import StaticPool as _StaticPool

    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "connect_args": {"check_same_thread": False},
        "poolclass": _StaticPool,
    }
app.config["REDIS_URL"] = os.environ.get("REDIS_URL", "redis://localhost:6379")

# Initialize extensions
db: Any = SQLAlchemy(app)
# T-028: bind tenant context into every SQLAlchemy transaction so the RLS
# policies installed by migration 20260417_003 enforce isolation at the
# PostgreSQL level. No-op on non-PG dialects (SQLite test paths).
install_set_local_listener(db)
jwt_manager = JWTManager(app)

# Redis with connection pooling
redis_pool = redis.ConnectionPool.from_url(
    app.config["REDIS_URL"],
    max_connections=int(os.environ.get("REDIS_MAX_CONNECTIONS", "20")),
)
redis_client = redis.Redis(connection_pool=redis_pool)


# Rate limiting
def _caller_key() -> str:
    """The signed-in user if the token is genuine, otherwise the address.

    Everyone arrives through the gateway, from one address. Counting by address
    alone would let one busy user, or one guessing at codes, use up everybody's
    allowance. Limits per client are the gateway's, which sees who is asking.
    """
    try:
        # Refresh tokens too, or renewing a session would count by address.
        verify_jwt_in_request(optional=True, verify_type=False)
        identity = get_jwt_identity()
    except Exception:  # noqa: BLE001 - any unusable token means "not signed in"
        identity = None
    return f"user:{identity}" if identity else get_remote_address()


limiter = Limiter(
    key_func=_caller_key,
    app=app,
    default_limits=["60 per minute", "1000 per hour"],
    storage_uri=app.config["REDIS_URL"],
)

logger = logging.getLogger(__name__)


def _peer_address() -> str:
    """Who is connected, normally the gateway. This is the connection's own
    address and never a header. Parsed, so it is safe to write to a log."""
    try:
        return str(ipaddress.ip_address(request.remote_addr or ""))
    except ValueError:
        return "unknown"


def _login_key() -> str:
    """Per account as well as address, so that one account under attack does
    not lock out everyone else arriving through the gateway."""
    data = request.get_json(silent=True)
    name = data.get("username") if isinstance(data, dict) else ""
    return f"{get_remote_address()}:{str(name)[:80].lower()}"


def _challenge_key() -> str:
    """Per pending login: each gets few tries, without blocking the others."""
    data = request.get_json(silent=True)
    pending = data.get("mfa_token") if isinstance(data, dict) else ""
    return f"mfa:{str(pending)[:64]}"


def _aside(work: Callable[..., Any], *args: Any) -> Any:
    """Hash in a thread. It takes some tenths of a second, in which one process
    could answer nobody else, and anyone may try to sign in."""
    monkey = sys.modules.get("gevent.monkey")  # there only if gevent serves us
    if monkey and monkey.is_module_patched("socket"):
        return sys.modules["gevent"].get_hub().threadpool.apply(work, args)
    return work(*args)


DUMMY_PASSWORD_HASH = bcrypt.hashpw(b"dummy-password-for-timing-only", bcrypt.gensalt())


# Enums
class UserRole(Enum):
    ADMIN = "admin"
    SECURITY_ANALYST = "security_analyst"
    AUDITOR = "auditor"
    OPERATOR = "operator"
    VIEWER = "viewer"


class UserStatus(Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"


# Database Models
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.Enum(UserRole), nullable=False)
    status = db.Column(db.Enum(UserStatus), default=UserStatus.ACTIVE)
    tenant_id = db.Column(db.BigInteger, nullable=True)
    mfa_secret = db.Column(db.Text, nullable=True)  # encrypted at rest (T-027)
    mfa_enabled = db.Column(db.Boolean, default=False)
    mfa_backup_codes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime)

    def set_password(self, password: str) -> None:
        """Hash and store password securely."""
        # Validate password strength
        if not self._validate_password_strength(password):
            raise ValueError("Password does not meet security requirements")
        # bcrypt returns bytes, decode to store as string
        hashed = _aside(bcrypt.hashpw, password.encode("utf-8"), bcrypt.gensalt())
        self.password_hash = hashed.decode("utf-8")

    def check_password(self, password: str) -> bool:
        """Verify password against stored hash."""
        if not self.password_hash:
            return False
        # Encode both for comparison
        stored_hash = (
            self.password_hash.encode("utf-8")
            if isinstance(self.password_hash, str)
            else self.password_hash
        )
        return _aside(bcrypt.checkpw, password.encode("utf-8"), stored_hash)

    @staticmethod
    def _validate_password_strength(password: str) -> bool:
        """Validate password meets security requirements."""
        if len(password) < 8:
            return False
        if not re.search(r"[A-Z]", password):
            return False
        if not re.search(r"[a-z]", password):
            return False
        if not re.search(r"\d", password):
            return False
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return False
        return True

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role.value,
            "status": self.status.value,
            "tenant_id": self.tenant_id,
            "created_at": self.created_at.isoformat(),
            "last_login": self.last_login.isoformat() if self.last_login else None,
        }


class TokenBlacklist(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(36), unique=True, nullable=False)
    revoked_at = db.Column(db.DateTime, default=datetime.utcnow)


class Tenant(db.Model):
    __tablename__ = "tenants"
    id = db.Column(db.BigInteger, primary_key=True, autoincrement=True)
    tenant_id = db.Column(db.String(36), unique=True, nullable=False)
    name = db.Column(db.String(200), unique=True, nullable=False)
    display_name = db.Column(db.String(200))
    status = db.Column(db.String(20), default="active", nullable=False)
    plan = db.Column(db.String(50), default="professional", nullable=False)
    settings = db.Column(db.Text, default="{}")
    data_region = db.Column(db.String(50), default="us-east-1")
    retention_days = db.Column(db.Integer, default=90)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    def to_dict(self):
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "display_name": self.display_name,
            "status": self.status,
            "plan": self.plan,
            "settings": self.settings,
            "data_region": self.data_region,
            "retention_days": self.retention_days,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


# Utility Functions
def require_role(required_role):
    def decorator(f):
        @wraps(f)
        @jwt_required()
        def decorated_function(*args, **kwargs):
            current_user = get_current_user()
            if current_user.role != required_role:
                return jsonify({"error": "Insufficient permissions"}), 403
            return f(*args, **kwargs)

        return decorated_function

    return decorator


def get_current_user():
    current_user_id = get_jwt_identity()
    try:
        return User.query.get(int(current_user_id))
    except (TypeError, ValueError):
        return User.query.get(current_user_id)


def rate_limit(key, limit=10, window=60):
    """Simple rate limiting using Redis. Counted first and judged by the result, so
    that requests at the same moment cannot all see the count from before."""
    if redis_client.incr(key) > limit:
        return False
    redis_client.expire(key, window)
    return True


def login_attempts_exceeded(user):
    """Check if user has exceeded login attempts"""
    if user.locked_until and user.locked_until <= datetime.utcnow():
        # The lock has run out. Leaving the count at its limit would keep the
        # account locked for good, since only a login clears it.
        user.failed_login_attempts = 0
        user.locked_until = None
        db.session.commit()
    return bool(user.locked_until) or user.failed_login_attempts >= 5


def increment_failed_login(user):
    """Increment failed login attempts"""
    # In the database: adding to what was read earlier would lose attempts made at
    # the same moment.
    user.failed_login_attempts = User.failed_login_attempts + 1
    db.session.commit()
    if user.failed_login_attempts >= 5:
        user.locked_until = datetime.utcnow() + timedelta(minutes=15)
    db.session.commit()


def default_tenant_id():
    raw = os.environ.get("DEFAULT_TENANT_ID")
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _bootstrap_tenant_id() -> int:
    return int(os.environ.get("BOOTSTRAP_TENANT_ID", "1"))


def provisioning_tenant_id() -> int | None:
    """The tenant for accounts no admin created: the one the first admin is in.

    None when that is not also the tenant requests run in. The account would be
    hidden from everyone, or belong to a tenant nobody chose.
    """
    tenant_id = _bootstrap_tenant_id()
    return tenant_id if tenant_id == default_tenant_id() else None


def _audit_tenant_id(*candidates):
    for candidate in candidates:
        if candidate is None:
            continue
        try:
            return int(candidate)
        except (TypeError, ValueError):
            continue
    return default_tenant_id()


def _audit_fail_soft(*args, **kwargs) -> None:
    """Call audit_log() but swallow AuditLogError.

    Use for paths where the security outcome (deny, durable revocation) is more
    important than the audit row. Login deny + logout fall here per the T-031
    call-site policy: a failed audit must not amplify a brute-force attack via
    audit DoS, and a token revocation must remain durable even if PG is down.
    """
    try:
        audit_log(*args, **kwargs)
    except AuditLogError:
        logger.exception("Audit log unavailable for fail-soft event")


def _refuse_locked(user, ip_addr):
    redis_client.incr(f"failed_login_ip:{ip_addr}")
    redis_client.expire(f"failed_login_ip:{ip_addr}", 3600)
    _audit_fail_soft(
        AuditCategory.AUTH,
        "login_blocked_locked",
        actor=f"user:{user.username}",
        detail={"ip": ip_addr},
    )
    remaining_time = (
        int((user.locked_until - datetime.utcnow()).total_seconds())
        if user.locked_until
        else 0
    )
    return jsonify(
        {
            "error": "Account temporarily locked due to too many failed attempts",
            "retry_after": max(0, remaining_time),
        }
    ), 403


def reset_login_attempts(user):
    """Reset failed login attempts after successful login"""
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = datetime.utcnow()
    db.session.commit()


def issue_tokens(user):
    """Start a session: an access and a refresh token sharing one session id,
    so that logging out with either ends both."""
    claims = {
        "tenant_id": user.tenant_id,
        "role": user.role.value,
        "sid": str(uuid.uuid4()),
    }
    return (
        create_access_token(identity=str(user.id), additional_claims=claims),
        create_refresh_token(identity=str(user.id), additional_claims=claims),
    )


def start_mfa_challenge(user):
    """Hold the login until the second factor is given."""
    mfa_token = secrets.token_urlsafe(32)
    redis_client.setex(f"mfa_challenge:{mfa_token}", 300, str(user.id))
    return jsonify(
        {
            "mfa_required": True,
            "mfa_token": mfa_token,
            "message": "MFA verification required",
        }
    ), 200


def _revoke(jti):
    if TokenBlacklist.query.filter_by(jti=jti).first() is None:
        db.session.add(TokenBlacklist(jti=jti))


# Routes
@app.route("/health", methods=["GET"])
def health_check():
    return jsonify(
        {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}
    ), 200


@app.route("/api/v1/auth/register", methods=["POST"])
@limiter.limit("10 per hour")
@require_role(UserRole.ADMIN)
def register():
    """Create an account. Admin only: the caller chooses the new user's role.

    The first admin comes from ADMIN_USERNAME, ADMIN_EMAIL and ADMIN_PASSWORD.
    """
    try:
        data = request.get_json()

        # Validate input
        required_fields = ["username", "email", "password", "role"]
        for field in required_fields:
            if field not in data:
                return jsonify({"error": f"Missing required field: {field}"}), 400

        # Validate email format
        email_pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        if not re.match(email_pattern, data["email"]):
            return jsonify({"error": "Invalid email format"}), 400

        # Validate username (alphanumeric, 3-50 chars)
        if not re.match(r"^[a-zA-Z0-9_]{3,50}$", data["username"]):
            return jsonify(
                {
                    "error": "Username must be 3-50 characters, alphanumeric and underscores only"
                }
            ), 400

        role = UserRole.__members__.get(str(data["role"]).upper())
        if role is None:
            return jsonify({"error": "Invalid role"}), 400

        # Check if user already exists
        existing_user = User.query.filter(
            (User.username == data["username"]) | (User.email == data["email"])
        ).first()

        if existing_user:
            return jsonify({"error": "Username or email already exists"}), 409

        # Create new user
        user = User(
            username=data["username"],
            email=data["email"],
            role=role,
            status=UserStatus.ACTIVE,
            tenant_id=default_tenant_id(),
        )

        # Set password with validation
        try:
            user.set_password(data["password"])
        except ValueError:
            return jsonify(
                {
                    "error": "Password does not meet security requirements",
                    "requirements": [
                        "Minimum 8 characters",
                        "At least one uppercase letter",
                        "At least one lowercase letter",
                        "At least one number",
                        'At least one special character (!@#$%^&*(),.?":{}|<>)',
                    ],
                }
            ), 400

        db.session.add(user)
        db.session.flush()
        try:
            audit_log(
                AuditCategory.AUTH,
                "user_registered",
                actor=f"user:{user.id}",
                tenant_id=_audit_tenant_id(user.tenant_id),
                detail={"username": user.username, "role": user.role.value},
            )
        except AuditLogError:
            db.session.rollback()
            logger.exception("Audit failure blocked user registration")
            return jsonify({"error": "Audit log unavailable"}), 500
        db.session.commit()

        logger.info(f"New user registered: {user.username}")

        return jsonify(
            {"message": "User registered successfully", "user": user.to_dict()}
        ), 201

    except Exception as e:
        db.session.rollback()
        logger.error(f"Registration error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/auth/login", methods=["POST"])
@limiter.limit("5 per minute", key_func=_login_key)
def login():
    try:
        data = request.get_json()

        if not data or "username" not in data or "password" not in data:
            return jsonify({"error": "Username and password required"}), 400

        username = data["username"]
        password = data["password"]
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify({"error": "Username and password must be strings"}), 400

        # Additional rate limiting, per account: everyone shares the gateway's address
        ip_addr = _peer_address()
        rate_limit_key = f"login_attempt:{_login_key()}"
        if not rate_limit(
            rate_limit_key, limit=5, window=300
        ):  # 5 attempts per 5 minutes
            logger.warning(f"Login rate limit exceeded from IP: {ip_addr}")
            return jsonify(
                {"error": "Too many login attempts. Please try again later."}
            ), 429

        user = User.query.filter_by(username=username).first()

        if user:
            if user.status != UserStatus.ACTIVE:
                redis_client.incr(f"failed_login_ip:{ip_addr}")
                redis_client.expire(f"failed_login_ip:{ip_addr}", 3600)
                _audit_fail_soft(
                    AuditCategory.AUTH,
                    "login_blocked_inactive",
                    actor=f"user:{username}",
                    detail={"ip": ip_addr, "status": user.status.value},
                )
                return jsonify({"error": "Account is inactive or suspended"}), 403

            if login_attempts_exceeded(user):
                return _refuse_locked(user, ip_addr)
        else:
            _aside(bcrypt.checkpw, password.encode("utf-8"), DUMMY_PASSWORD_HASH)

        if not user or not user.check_password(password):
            # Increment failed attempts for both IP and user
            if user:
                increment_failed_login(user)
            redis_client.incr(f"failed_login_ip:{ip_addr}")
            redis_client.expire(f"failed_login_ip:{ip_addr}", 3600)
            _audit_fail_soft(
                AuditCategory.AUTH,
                "login_failed",
                actor=f"user:{username}",
                detail={"ip": ip_addr},
            )
            return jsonify({"error": "Invalid credentials"}), 401

        # Others may have been guessing while this password was hashed.
        db.session.refresh(user)
        if login_attempts_exceeded(user):
            return _refuse_locked(user, ip_addr)

        # Audit before token issuance (fail-closed audit-then-act ordering).
        try:
            audit_log(
                AuditCategory.AUTH,
                "login_success",
                actor=f"user:{user.id}",
                tenant_id=user.tenant_id,
                detail={"username": user.username, "ip": ip_addr},
            )
        except AuditLogError:
            db.session.rollback()
            logger.exception("Audit failure blocked login")
            return jsonify({"error": "Audit log unavailable"}), 500

        # If MFA is enabled, require second factor before issuing full tokens.
        # Failures are cleared only once that is given: a known password must
        # not buy a fresh set of guesses at the code.
        if user.mfa_enabled and user.mfa_secret:
            return start_mfa_challenge(user)

        # Reset login attempts and update last login
        reset_login_attempts(user)

        # Generate access and refresh tokens with tenant context
        access_token, refresh_token = issue_tokens(user)

        logger.info(f"Successful login for user: {user.username} from IP: {ip_addr}")

        return jsonify(
            {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "user": user.to_dict(),
                "token_type": "Bearer",
                "expires_in": int(
                    app.config["JWT_ACCESS_TOKEN_EXPIRES"].total_seconds()
                ),
            }
        ), 200

    except Exception as e:
        logger.error(f"Login error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/auth/mfa/challenge", methods=["POST"])
@limiter.limit("5 per minute; 30 per hour", key_func=_challenge_key)
def mfa_challenge():
    """Complete MFA challenge: exchange mfa_token + TOTP code for full JWT."""
    try:
        import pyotp
        import hashlib
        import json as _json

        data = request.get_json()
        if not data or "mfa_token" not in data or "code" not in data:
            return jsonify({"error": "mfa_token and code required"}), 400

        mfa_token = data["mfa_token"]
        code = data["code"]
        if not isinstance(mfa_token, str) or not isinstance(code, str):
            return jsonify({"error": "mfa_token and code must be strings"}), 400

        # Look up pending MFA challenge
        user_id = redis_client.get(f"mfa_challenge:{mfa_token}")
        if not user_id:
            return jsonify({"error": "Invalid or expired MFA token"}), 401

        user_id = user_id.decode("utf-8") if isinstance(user_id, bytes) else user_id
        user = User.query.get(int(user_id))
        if not user or not user.mfa_secret:
            return jsonify({"error": "User not found or MFA not configured"}), 401
        if user.status != UserStatus.ACTIVE:
            return jsonify({"error": "Invalid or inactive user"}), 401
        if login_attempts_exceeded(user):
            return jsonify(
                {"error": "Account temporarily locked due to too many failed attempts"}
            ), 403

        # Try TOTP code first (secret stored encrypted at rest — T-027)
        totp = pyotp.TOTP(decrypt(user.mfa_secret))
        verified = totp.verify(code, valid_window=1)

        # Try backup codes if TOTP fails
        if not verified and user.mfa_backup_codes:
            code_hash = hashlib.sha256(code.encode()).hexdigest()
            backup_codes = _json.loads(user.mfa_backup_codes)
            if code_hash in backup_codes:
                backup_codes.remove(code_hash)
                user.mfa_backup_codes = _json.dumps(backup_codes)
                verified = True

        if not verified:
            increment_failed_login(user)
            return jsonify({"error": "Invalid TOTP code"}), 401

        # Consume the challenge token
        redis_client.delete(f"mfa_challenge:{mfa_token}")

        # Issue full JWT tokens. The reset also saves a used backup code.
        reset_login_attempts(user)
        access_token, refresh_token = issue_tokens(user)

        return jsonify(
            {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "user": user.to_dict(),
                "token_type": "Bearer",
                "expires_in": int(
                    app.config["JWT_ACCESS_TOKEN_EXPIRES"].total_seconds()
                ),
            }
        ), 200

    except Exception as e:
        logger.error(f"MFA challenge error: {str(e)}")
        return jsonify({"error": "MFA verification failed"}), 500


@app.route("/api/v1/auth/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    """Refresh access token using refresh token."""
    try:
        current_user_id = get_jwt_identity()
        try:
            user = User.query.get(int(current_user_id))
        except (TypeError, ValueError):
            user = User.query.get(current_user_id)

        if not user or user.status != UserStatus.ACTIVE:
            return jsonify({"error": "Invalid or inactive user"}), 401

        additional_claims = {
            "tenant_id": user.tenant_id,
            "role": user.role.value,
        }
        sid = get_jwt().get("sid")
        if sid:
            additional_claims["sid"] = sid
        access_token = create_access_token(
            identity=current_user_id, additional_claims=additional_claims
        )

        return jsonify(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": int(
                    app.config["JWT_ACCESS_TOKEN_EXPIRES"].total_seconds()
                ),
            }
        ), 200

    except Exception as e:
        logger.error(f"Token refresh error: {str(e)}")
        return jsonify({"error": "Token refresh failed"}), 500


@app.route("/api/v1/auth/logout", methods=["POST"])
@jwt_required()
def logout():
    try:
        # Get the JWT's unique identifier (jti) from the token payload
        jwt_payload = get_jwt()
        jti = jwt_payload.get("jti")
        user_id = get_jwt_identity()

        if not jti:
            return jsonify({"error": "Invalid token"}), 400

        # Blacklist the token, and with it the rest of its session: the refresh
        # token would otherwise go on issuing new access tokens for weeks.
        _revoke(jti)
        if jwt_payload.get("sid"):
            _revoke(jwt_payload["sid"])
        db.session.commit()

        # Also store in Redis for faster lookup
        redis_client.setex(f"token_blacklist:{jti}", 86400, "revoked")

        logger.info(f"User logged out: {user_id}")
        _audit_fail_soft(
            AuditCategory.AUTH,
            "logout",
            actor=f"user:{user_id}",
        )

        return jsonify({"message": "Successfully logged out"}), 200

    except Exception as e:
        db.session.rollback()
        logger.error(f"Logout error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/auth/profile", methods=["GET"])
@jwt_required()
def get_profile():
    try:
        user = get_current_user()
        if not user:
            return jsonify({"error": "User not found"}), 404

        return jsonify({"user": user.to_dict()}), 200

    except Exception as e:
        logger.error(f"Profile error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/auth/change-password", methods=["PUT"])
@limiter.limit("5 per minute; 30 per hour")
@jwt_required()
def change_password():
    try:
        user = get_current_user()
        data = request.get_json()

        if not data or "current_password" not in data or "new_password" not in data:
            return jsonify({"error": "Current and new password required"}), 400

        if not all(
            isinstance(data[f], str) for f in ("current_password", "new_password")
        ):
            return jsonify({"error": "Passwords must be strings"}), 400

        if not user.check_password(data["current_password"]):
            return jsonify({"error": "Current password incorrect"}), 401

        try:
            user.set_password(data["new_password"])
        except ValueError:
            return jsonify(
                {"error": "Password does not meet security requirements"}
            ), 400

        # Whoever held the old password may hold a session from it. Tokens
        # issued before this row's time are refused; everyone signs in again.
        marker = TokenBlacklist.query.filter_by(jti=f"user:{user.id}").first()
        if marker is None:
            marker = TokenBlacklist(jti=f"user:{user.id}")
            db.session.add(marker)
        marker.revoked_at = datetime.utcnow()
        db.session.commit()

        logger.info(f"Password changed for user: {user.username}")

        return jsonify({"message": "Password updated successfully"}), 200

    except Exception as e:
        logger.error(f"Change password error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/auth/users", methods=["GET"])
@require_role(UserRole.ADMIN)
def get_users():
    try:
        page = request.args.get("page", 1, type=int)
        per_page = request.args.get("per_page", 10, type=int)
        role_filter = request.args.get("role")

        query = User.query

        if role_filter:
            query = query.filter(User.role == getattr(UserRole, role_filter.upper()))

        users = query.paginate(page=page, per_page=per_page, error_out=False)

        return jsonify(
            {
                "users": [user.to_dict() for user in users.items],
                "total": users.total,
                "pages": users.pages,
                "current_page": page,
            }
        ), 200

    except Exception as e:
        logger.error(f"Get users error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/auth/users/<int:user_id>", methods=["PUT"])
@require_role(UserRole.ADMIN)
def update_user(user_id):
    user = User.query.get_or_404(user_id)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    try:
        payload = UserUpdateSchema.model_validate(data)
    except ValidationError as exc:
        return jsonify(
            {
                "error": "Invalid request body",
                "details": [
                    {"field": ".".join(str(p) for p in e["loc"]), "msg": e["msg"]}
                    for e in exc.errors()
                ],
            }
        ), 400

    try:
        # role/status are validated against the UserRole/UserStatus allow-list
        # in UserUpdateSchema (SEC-06); enum values are the lowercase names.
        if payload.role is not None:
            user.role = UserRole(payload.role)
        if payload.status is not None:
            user.status = UserStatus(payload.status)

        db.session.flush()
        try:
            audit_log(
                AuditCategory.CONFIG_CHANGE,
                "user_updated",
                tenant_id=_audit_tenant_id(user.tenant_id),
                detail={"target_user": user.username, "changes": data},
            )
        except AuditLogError:
            db.session.rollback()
            logger.exception("Audit failure blocked user update")
            return jsonify({"error": "Audit log unavailable"}), 500
        db.session.commit()

        logger.info(
            f"User updated by admin: {get_current_user().username} updated {user.username}"
        )

        return jsonify(
            {"message": "User updated successfully", "user": user.to_dict()}
        ), 200

    except Exception as e:
        db.session.rollback()
        logger.error(f"Update user error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


# ── Tenant CRUD (admin only) ───────────────────────────────────────────────


@app.route("/api/v1/tenants", methods=["POST"])
@require_role(UserRole.ADMIN)
def create_tenant():
    try:
        data = request.get_json()
        if not data or "name" not in data:
            return jsonify({"error": "Tenant name required"}), 400

        import uuid

        tenant = Tenant(
            tenant_id=str(uuid.uuid4()),
            name=data["name"],
            display_name=data.get("display_name", data["name"]),
            plan=data.get("plan", "professional"),
            data_region=data.get("data_region", "us-east-1"),
            retention_days=data.get("retention_days", 90),
        )
        db.session.add(tenant)
        db.session.flush()
        try:
            audit_log(
                AuditCategory.CONFIG_CHANGE,
                "tenant_created",
                tenant_id=default_tenant_id(),
                detail={"tenant_name": tenant.name, "plan": tenant.plan},
            )
        except AuditLogError:
            db.session.rollback()
            logger.exception("Audit failure blocked tenant create")
            return jsonify({"error": "Audit log unavailable"}), 500
        db.session.commit()
        logger.info(f"Tenant created: {tenant.name}")
        return jsonify({"tenant": tenant.to_dict()}), 201
    except Exception as e:
        db.session.rollback()
        logger.error(f"Create tenant error: {e}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/tenants", methods=["GET"])
@require_role(UserRole.ADMIN)
def list_tenants():
    try:
        tenants = Tenant.query.filter(Tenant.status != "deactivated").all()
        return jsonify({"tenants": [t.to_dict() for t in tenants]}), 200
    except Exception as e:
        logger.error(f"List tenants error: {e}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/tenants/<int:tenant_pk>", methods=["GET"])
@require_role(UserRole.ADMIN)
def get_tenant(tenant_pk):
    try:
        tenant = Tenant.query.get_or_404(tenant_pk)
        return jsonify({"tenant": tenant.to_dict()}), 200
    except Exception as e:
        logger.error(f"Get tenant error: {e}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/tenants/<int:tenant_pk>", methods=["PUT"])
@require_role(UserRole.ADMIN)
def update_tenant(tenant_pk):
    try:
        tenant = Tenant.query.get_or_404(tenant_pk)
        data = request.get_json()
        for field in (
            "display_name",
            "plan",
            "data_region",
            "retention_days",
            "settings",
        ):
            if field in data:
                setattr(tenant, field, data[field])
        db.session.commit()
        return jsonify({"tenant": tenant.to_dict()}), 200
    except Exception as e:
        db.session.rollback()
        logger.error(f"Update tenant error: {e}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/api/v1/tenants/<int:tenant_pk>", methods=["DELETE"])
@require_role(UserRole.ADMIN)
def deactivate_tenant(tenant_pk):
    try:
        tenant = Tenant.query.get_or_404(tenant_pk)
        tenant.status = "deactivated"
        db.session.flush()
        try:
            audit_log(
                AuditCategory.CONFIG_CHANGE,
                "tenant_deactivated",
                tenant_id=default_tenant_id(),
                detail={"tenant_name": tenant.name},
            )
        except AuditLogError:
            db.session.rollback()
            logger.exception("Audit failure blocked tenant deactivation")
            return jsonify({"error": "Audit log unavailable"}), 500
        db.session.commit()
        logger.info(f"Tenant deactivated: {tenant.name}")
        return jsonify({"message": "Tenant deactivated"}), 200
    except Exception as e:
        db.session.rollback()
        logger.error(f"Deactivate tenant error: {e}")
        return jsonify({"error": "Internal server error"}), 500


# Verify token endpoint
@app.route("/api/v1/auth/verify", methods=["POST"])
@limiter.exempt  # called by the gateway for every request to the platform
@jwt_required()
def verify_token():
    """Verify authentication token and return user info"""
    try:
        current_user_id = get_jwt_identity()
        try:
            user = User.query.get(int(current_user_id))
        except (TypeError, ValueError):
            user = User.query.get(current_user_id)

        if not user or user.status != UserStatus.ACTIVE:
            return jsonify({"error": "Invalid or inactive user"}), 401

        return jsonify({"user": user.to_dict()}), 200

    except Exception as e:
        logger.error(f"Token verification error: {str(e)}")
        return jsonify({"error": "Token verification failed"}), 500


# Error handlers
@jwt_manager.expired_token_loader
def expired_token_callback(jwt_header, jwt_payload):
    return jsonify({"error": "Token has expired"}), 401


@jwt_manager.invalid_token_loader
def invalid_token_callback(error):
    return jsonify({"error": "Invalid token"}), 401


@jwt_manager.unauthorized_loader
def missing_token_callback(error):
    return jsonify({"error": "Authorization token required"}), 401


@jwt_manager.revoked_token_loader
def revoked_token_callback(jwt_header, jwt_payload):
    return jsonify({"error": "Token has been revoked"}), 401


def _bootstrap_initial_admin():
    """Create DB tables and initial admin from environment variables if no admin exists.

    Runs at module import (gunicorn worker boot). Since this is outside any
    Flask request, the ``_lib.tenancy`` after_begin listener does NOT fire,
    so RLS sees no ``app.tenant_id`` and the WITH CHECK clause on the
    ``users`` policy rejects the admin INSERT. We bind the bootstrap tenant
    explicitly via ``set_config`` and tag the admin row with that tenant.

    BOOTSTRAP_TENANT_ID env var overrides the default (1). The bootstrap
    tenant doesn't need a row in the ``tenants`` table — ``users.tenant_id``
    has no FK enforcement. Tenancy admin operations create real tenant rows
    later via the management API.
    """
    from sqlalchemy import text as _sql_text

    bootstrap_tid = _bootstrap_tenant_id()

    with app.app_context():
        try:
            db.create_all()

            # Bind tenant context for the RLS policies. set_config with
            # is_local=true scopes the GUC to the current transaction; the
            # SELECT below auto-begins the tx, and the subsequent INSERT
            # rides the same tx until commit.
            db.session.execute(
                _sql_text("SELECT set_config('app.tenant_id', :tid, true)"),
                {"tid": str(bootstrap_tid)},
            )

            if User.query.filter(User.role == UserRole.ADMIN).first() is None:
                # Get admin credentials from environment (required for production)
                uname = os.environ.get("ADMIN_USERNAME")
                email = os.environ.get("ADMIN_EMAIL")
                pwd = os.environ.get("ADMIN_PASSWORD")

                if not all([uname, email, pwd]):
                    logger.warning(
                        "ADMIN_USERNAME, ADMIN_EMAIL, and ADMIN_PASSWORD must be set "
                        "to create initial admin user"
                    )
                    return

                # Create admin with bypassed password validation for initial setup
                u = User(
                    username=uname,
                    email=email,
                    role=UserRole.ADMIN,
                    status=UserStatus.ACTIVE,
                    password_hash="",
                    tenant_id=bootstrap_tid,
                )
                # Directly set hash for initial admin (bypasses validation)
                hashed = _aside(bcrypt.hashpw, pwd.encode("utf-8"), bcrypt.gensalt())
                u.password_hash = hashed.decode("utf-8")

                db.session.add(u)
                db.session.commit()
                logger.info(f"Created initial admin: {uname}")

        except Exception as e:
            db.session.rollback()
            logger.warning(f"Bootstrap initial admin: {e}")


# Token blacklist check callback
@jwt_manager.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    """Check if token is in blacklist."""
    jti = jwt_payload.get("jti")
    # Check Redis first (faster); only treat explicit "revoked" marker as blacklisted
    try:
        raw = redis_client.get(f"token_blacklist:{jti}")
        if isinstance(raw, (bytes, str)) and raw in (b"revoked", "revoked"):
            return True
    except Exception:
        pass
    # Fall back to database
    identity = jwt_payload.get("sub")
    names = [jti, jwt_payload.get("sid"), f"user:{identity}"]
    entries = TokenBlacklist.query.filter(
        TokenBlacklist.jti.in_([n for n in names if n])
    )
    for entry in entries:
        if entry.jti != f"user:{identity}":
            return True
        # Password changed: only tokens from before the change are revoked. Issue
        # times are whole seconds, so the second of the change counts as before.
        changed_at = calendar.timegm(entry.revoked_at.utctimetuple())
        if jwt_payload.get("iat", 0) <= changed_at:
            return True
    # A token outlives the account it was issued to. Refusing it here covers
    # every route, not only those that remember to look at the status.
    try:
        user = User.query.get(int(identity))
    except (TypeError, ValueError):
        user = None
    return user is None or user.status != UserStatus.ACTIVE


# Ensure DB and initial admin (runs on import, e.g. gunicorn)
_bootstrap_initial_admin()

# Register enterprise auth (OIDC, SAML, MFA, SCIM) blueprints
from enterprise_auth import register_enterprise_auth

register_enterprise_auth(app)

# Guessing a code or password from a stolen session must be as slow as at login.
for _name in ("mfa.mfa_verify", "mfa.mfa_disable", "mfa.mfa_backup_codes"):
    if _name in app.view_functions:
        app.view_functions[_name] = limiter.limit("5 per minute; 30 per hour")(
            app.view_functions[_name]
        )
# Used before anyone is signed in, so an allowance here would be shared by all.
for _name in ("oidc", "saml", "scim"):
    if _name in app.blueprints:
        limiter.exempt(app.blueprints[_name])
# Probed every few seconds. A 429 here marks a healthy service as failed.
for _name in ("health_check", "prometheus_metrics"):
    if _name in app.view_functions:
        limiter.exempt(app.view_functions[_name])


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    if debug_mode:
        logger.warning("Running in DEBUG mode - DO NOT use in production!")

    app.run(
        host=bind_host(), port=int(os.environ.get("PORT", "5000")), debug=debug_mode
    )
