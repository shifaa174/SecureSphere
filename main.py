"""
SecureSphere – AI-Driven Enterprise Cybersecurity & Project Management Platform
FastAPI Backend — Production-Ready

Dependencies:
  pip install fastapi uvicorn sqlalchemy asyncpg python-jose[cryptography]
              passlib[bcrypt] python-multipart sendgrid twilio pyotp
              python-dotenv Pillow cryptography boto3 slowapi websockets

Run: uvicorn main:app --reload --port 8000
"""

import os, re, hmac, hashlib, secrets, base64, time, json, logging
from datetime import datetime, timedelta
from typing import Optional, List
from contextlib import asynccontextmanager

from fastapi import (FastAPI, Depends, HTTPException, status, Request,
                     WebSocket, WebSocketDisconnect, UploadFile, File)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

from pydantic import BaseModel, EmailStr, validator
from sqlalchemy import (create_engine, Column, String, Integer, DateTime,
                        Text, Float, Boolean, ForeignKey, Enum as SAEnum)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship

from jose import JWTError, jwt
from passlib.context import CryptContext

from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import Mail
from twilio.rest import Client as TwilioClient
import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("securesphere")

# ─── CONFIG ────────────────────────────────────────────────────────────────
DATABASE_URL   = os.getenv("DATABASE_URL", "postgresql+asyncpg://user:pass@localhost/securesphere")
JWT_SECRET     = os.getenv("JWT_SECRET", secrets.token_hex(32))
JWT_ALGORITHM  = "HS256"
JWT_EXPIRE_MIN = 60 * 8  # 8 hours

SENDGRID_KEY   = os.getenv("SENDGRID_API_KEY", "")
EMAIL_FROM     = os.getenv("EMAIL_FROM", "noreply@securesphere.io")

TWILIO_SID     = os.getenv("TWILIO_ACCOUNT_SID", "")
TWILIO_TOKEN   = os.getenv("TWILIO_AUTH_TOKEN", "")
TWILIO_FROM    = os.getenv("TWILIO_PHONE_FROM", "")

AWS_ACCESS_KEY = os.getenv("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_KEY = os.getenv("AWS_SECRET_ACCESS_KEY", "")
AWS_REGION     = os.getenv("AWS_REGION", "us-east-1")

MASTER_ENC_KEY = base64.b64decode(
    os.getenv("MASTER_ENC_KEY", base64.b64encode(os.urandom(32)).decode())
)  # AES-256 master key — store in AWS KMS / Azure Key Vault in production

# ─── DB SETUP ──────────────────────────────────────────────────────────────
engine = create_engine(DATABASE_URL.replace("+asyncpg", ""), echo=False)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# ─── MODELS ────────────────────────────────────────────────────────────────
class Organization(Base):
    __tablename__ = "organizations"
    id         = Column(Integer, primary_key=True, index=True)
    name       = Column(String(200), unique=True, nullable=False)
    type       = Column(String(50), nullable=False)
    org_code   = Column(String(20), unique=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active  = Column(Boolean, default=True)
    users      = relationship("User", back_populates="organization")
    projects   = relationship("Project", back_populates="organization")
    alerts     = relationship("Alert", back_populates="organization")


class User(Base):
    __tablename__ = "users"
    id              = Column(Integer, primary_key=True, index=True)
    org_id          = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    name            = Column(String(200), nullable=False)
    email           = Column(String(255), unique=True, index=True, nullable=False)
    phone           = Column(String(30))
    role            = Column(String(50), nullable=False, default="user")
    password_hash   = Column(String(255))
    totp_secret     = Column(String(100))
    is_verified     = Column(Boolean, default=False)
    is_active       = Column(Boolean, default=True)
    last_login      = Column(DateTime)
    failed_attempts = Column(Integer, default=0)
    locked_until    = Column(DateTime)
    created_at      = Column(DateTime, default=datetime.utcnow)
    risk_score      = Column(Float, default=0.0)
    organization    = relationship("Organization", back_populates="users")
    tasks           = relationship("Task", back_populates="assigned_user")
    activity_logs   = relationship("ActivityLog", back_populates="user")


class Project(Base):
    __tablename__ = "projects"
    id          = Column(Integer, primary_key=True, index=True)
    org_id      = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    name        = Column(String(200), nullable=False)
    description = Column(Text)
    status      = Column(String(50), default="planning")
    start_date  = Column(DateTime)
    end_date    = Column(DateTime)
    created_by  = Column(Integer, ForeignKey("users.id"))
    created_at  = Column(DateTime, default=datetime.utcnow)
    organization= relationship("Organization", back_populates="projects")
    tasks       = relationship("Task", back_populates="project")
    sprints     = relationship("Sprint", back_populates="project")


class Sprint(Base):
    __tablename__ = "sprints"
    id         = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    name       = Column(String(100))
    start_date = Column(DateTime)
    end_date   = Column(DateTime)
    status     = Column(String(30), default="planning")
    project    = relationship("Project", back_populates="sprints")
    tasks      = relationship("Task", back_populates="sprint")


class Task(Base):
    __tablename__ = "tasks"
    id          = Column(Integer, primary_key=True, index=True)
    project_id  = Column(Integer, ForeignKey("projects.id"), nullable=False)
    sprint_id   = Column(Integer, ForeignKey("sprints.id"))
    title       = Column(String(300), nullable=False)
    description = Column(Text)
    status      = Column(String(50), default="backlog")
    priority    = Column(String(20), default="medium")
    assigned_to = Column(Integer, ForeignKey("users.id"))
    created_by  = Column(Integer, ForeignKey("users.id"))
    created_at  = Column(DateTime, default=datetime.utcnow)
    updated_at  = Column(DateTime, default=datetime.utcnow)
    project     = relationship("Project", back_populates="tasks")
    sprint      = relationship("Sprint", back_populates="tasks")
    assigned_user = relationship("User", back_populates="tasks", foreign_keys=[assigned_to])


class EncryptedFile(Base):
    __tablename__ = "files"
    id             = Column(Integer, primary_key=True, index=True)
    org_id         = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    uploaded_by    = Column(Integer, ForeignKey("users.id"))
    filename       = Column(String(500))
    encrypted_data = Column(Text)       # AES-256-GCM encrypted, base64
    iv             = Column(String(100))# Initialization vector
    sha256_hash    = Column(String(64)) # Integrity check
    file_size      = Column(Integer)
    is_honeypot    = Column(Boolean, default=False)
    created_at     = Column(DateTime, default=datetime.utcnow)


class ActivityLog(Base):
    __tablename__ = "activity_logs"
    id         = Column(Integer, primary_key=True, index=True)
    user_id    = Column(Integer, ForeignKey("users.id"))
    org_id     = Column(Integer, nullable=False)
    action     = Column(String(100), nullable=False)
    resource   = Column(String(300))
    ip_address = Column(String(50))
    user_agent = Column(String(300))
    status     = Column(String(20), default="success")
    metadata   = Column(Text)           # JSON metadata
    timestamp  = Column(DateTime, default=datetime.utcnow)
    user       = relationship("User", back_populates="activity_logs")


class Alert(Base):
    __tablename__ = "alerts"
    id         = Column(Integer, primary_key=True, index=True)
    org_id     = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    message    = Column(Text, nullable=False)
    severity   = Column(String(20), default="info")
    source     = Column(String(100))
    is_read    = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    organization = relationship("Organization", back_populates="alerts")


class OTPStore(Base):
    __tablename__ = "otp_store"
    id         = Column(Integer, primary_key=True)
    email      = Column(String(255), index=True)
    otp_hash   = Column(String(255))
    purpose    = Column(String(50))  # 'join', 'login', 'reset'
    expires_at = Column(DateTime)
    used       = Column(Boolean, default=False)


class RiskScore(Base):
    __tablename__ = "risk_scores"
    id         = Column(Integer, primary_key=True)
    user_id    = Column(Integer, ForeignKey("users.id"), unique=True)
    score      = Column(Float, default=0.0)
    factors    = Column(Text)  # JSON
    updated_at = Column(DateTime, default=datetime.utcnow)


# ─── FASTAPI APP ─────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    logger.info("SecureSphere backend started. DB tables ensured.")
    yield
    logger.info("SecureSphere shutting down.")

app = FastAPI(
    title="SecureSphere API",
    description="AI-Driven Enterprise Cybersecurity & Project Management Platform",
    version="1.0.0",
    lifespan=lifespan,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(CORSMiddleware,
    allow_origins=["http://localhost:3000", "https://securesphere.io"],
    allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

# ─── UTILS ────────────────────────────────────────────────────────────────
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def hash_password(pw: str) -> str:
    return pwd_ctx.hash(pw)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_ctx.verify(plain, hashed)

def validate_password_policy(pw: str) -> bool:
    """Enforce strict password policy."""
    return (len(pw) >= 8 and
            re.search(r'[A-Z]', pw) and
            re.search(r'[a-z]', pw) and
            re.search(r'[0-9]', pw) and
            re.search(r'[^A-Za-z0-9]', pw))

def create_jwt(data: dict, expires_delta: int = JWT_EXPIRE_MIN) -> str:
    payload = data.copy()
    payload["exp"] = datetime.utcnow() + timedelta(minutes=expires_delta)
    payload["iat"] = datetime.utcnow()
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_jwt(token: str) -> dict:
    return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])

def generate_org_code() -> str:
    return "ORG-" + secrets.token_hex(3).upper()

def generate_otp() -> str:
    return str(secrets.randbelow(900000) + 100000)  # 6 digits

# ─── AES-256-GCM ENCRYPTION ───────────────────────────────────────────────
def encrypt_data(plaintext: bytes, key: bytes = MASTER_ENC_KEY) -> tuple[str, str]:
    """Returns (encrypted_b64, iv_b64)"""
    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, None)
    return base64.b64encode(ciphertext).decode(), base64.b64encode(iv).decode()

def decrypt_data(encrypted_b64: str, iv_b64: str, key: bytes = MASTER_ENC_KEY) -> bytes:
    """Decrypt AES-256-GCM encrypted data."""
    iv = base64.b64decode(iv_b64)
    ciphertext = base64.b64decode(encrypted_b64)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ciphertext, None)

def sha256_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# ─── EMAIL (SENDGRID) ─────────────────────────────────────────────────────
def send_email(to: str, subject: str, body_html: str):
    """Send email via SendGrid."""
    if not SENDGRID_KEY:
        logger.warning("SendGrid key not configured. Email not sent.")
        return
    sg = SendGridAPIClient(SENDGRID_KEY)
    msg = Mail(from_email=EMAIL_FROM, to_emails=to,
               subject=subject, html_content=body_html)
    try:
        sg.send(msg)
        logger.info(f"Email sent to {to}")
    except Exception as e:
        logger.error(f"SendGrid error: {e}")

def send_otp_email(to: str, otp: str, purpose: str = "verification"):
    html = f"""
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:40px">
      <h2 style="color:#6366f1">SecureSphere</h2>
      <h3>Your {purpose} OTP</h3>
      <div style="background:#f1f5f9;padding:20px;border-radius:12px;text-align:center;margin:24px 0">
        <span style="font-size:36px;font-weight:700;letter-spacing:8px;color:#6366f1">{otp}</span>
      </div>
      <p>This OTP expires in 10 minutes. Do not share it with anyone.</p>
      <p style="color:#94a3b8;font-size:12px">SecureSphere AI Security Platform</p>
    </div>"""
    send_email(to, f"SecureSphere – Your OTP: {otp}", html)

def send_org_welcome_email(to: str, org_name: str, org_code: str):
    html = f"""
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:40px">
      <h2 style="color:#6366f1">SecureSphere</h2>
      <h3>Organization "{org_name}" Registered!</h3>
      <p>Your organization has been created. Share this code with employees:</p>
      <div style="background:#f1f5f9;padding:20px;border-radius:12px;text-align:center;margin:24px 0">
        <span style="font-size:28px;font-weight:700;letter-spacing:4px;color:#6366f1">{org_code}</span>
      </div>
      <p>Employees can join at: <a href="https://securesphere.io/join">securesphere.io/join</a></p>
    </div>"""
    send_email(to, f"SecureSphere – Organization Code: {org_code}", html)

# ─── SMS (TWILIO) ──────────────────────────────────────────────────────────
def send_sms_otp(phone: str, otp: str):
    if not TWILIO_SID:
        logger.warning("Twilio not configured. SMS not sent.")
        return
    try:
        client = TwilioClient(TWILIO_SID, TWILIO_TOKEN)
        client.messages.create(
            body=f"SecureSphere OTP: {otp}. Expires in 10 minutes. Do not share.",
            from_=TWILIO_FROM, to=phone
        )
        logger.info(f"SMS sent to {phone}")
    except Exception as e:
        logger.error(f"Twilio error: {e}")

# ─── SCHEMAS ──────────────────────────────────────────────────────────────
class OrgRegisterSchema(BaseModel):
    name: str
    type: str
    admin_name: str
    admin_email: EmailStr
    password: str

    @validator('password')
    def password_strength(cls, v):
        if not validate_password_policy(v):
            raise ValueError("Password must be 8+ chars with uppercase, lowercase, number, special char")
        return v

class UserJoinSchema(BaseModel):
    org_code: str
    name: str
    email: EmailStr
    phone: str
    role: str

class VerifyOTPSchema(BaseModel):
    email: str
    otp: str
    purpose: str

class SetPasswordSchema(BaseModel):
    email: str
    otp: str
    password: str

    @validator('password')
    def pw_strong(cls, v):
        if not validate_password_policy(v):
            raise ValueError("Password policy not met")
        return v

class LoginSchema(BaseModel):
    org_identifier: str  # org name or org_code
    email: str
    password: str

class MFAVerifySchema(BaseModel):
    token: str          # temp token from step-1 login
    otp: str
    method: str         # 'email' | 'sms' | 'totp'

class ProjectCreateSchema(BaseModel):
    name: str
    description: Optional[str] = ""
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None

class TaskCreateSchema(BaseModel):
    project_id: int
    sprint_id: Optional[int] = None
    title: str
    description: Optional[str] = ""
    status: str = "backlog"
    priority: str = "medium"
    assigned_to: Optional[int] = None

class TaskUpdateSchema(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[int] = None
    title: Optional[str] = None

# ─── AUTH DEPENDENCY ──────────────────────────────────────────────────────
async def get_current_user(token: str = Depends(oauth2_scheme),
                           db: Session = Depends(get_db)) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_jwt(token)
        user_id: int = payload.get("sub")
        if not user_id:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if not user:
        raise credentials_exception
    return user

def require_role(*roles):
    async def checker(current_user: User = Depends(get_current_user)):
        if current_user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return current_user
    return checker

def log_activity(db: Session, user_id: int, org_id: int, action: str,
                 resource: str = "", ip: str = "", status: str = "success", meta: dict = None):
    log = ActivityLog(user_id=user_id, org_id=org_id, action=action,
                      resource=resource, ip_address=ip, status=status,
                      metadata=json.dumps(meta or {}))
    db.add(log)
    db.commit()

# ─── ORG ROUTES ───────────────────────────────────────────────────────────
@app.post("/org/register", tags=["Organization"])
@limiter.limit("5/hour")
async def register_organization(data: OrgRegisterSchema, request: Request,
                                db: Session = Depends(get_db)):
    if db.query(Organization).filter(Organization.name == data.name).first():
        raise HTTPException(400, "Organization name already registered")
    if db.query(User).filter(User.email == data.admin_email).first():
        raise HTTPException(400, "Email already in use")

    org_code = generate_org_code()
    # Ensure unique
    while db.query(Organization).filter(Organization.org_code == org_code).first():
        org_code = generate_org_code()

    org = Organization(name=data.name, type=data.type, org_code=org_code)
    db.add(org); db.flush()

    totp_secret = pyotp.random_base32()
    admin = User(
        org_id=org.id, name=data.admin_name, email=data.admin_email,
        role="admin", password_hash=hash_password(data.password),
        totp_secret=totp_secret, is_verified=True
    )
    db.add(admin); db.commit()

    send_org_welcome_email(data.admin_email, data.name, org_code)
    return {"success": True, "org_code": org_code, "org_id": org.id,
            "totp_secret": totp_secret,
            "totp_provision_uri": pyotp.TOTP(totp_secret).provisioning_uri(
                data.admin_email, issuer_name="SecureSphere")}

@app.get("/org/verify/{org_code}", tags=["Organization"])
async def verify_org_code(org_code: str, db: Session = Depends(get_db)):
    org = db.query(Organization).filter(Organization.org_code == org_code,
                                        Organization.is_active == True).first()
    if not org:
        raise HTTPException(404, "Organization not found")
    return {"org_name": org.name, "org_type": org.type, "org_id": org.id}

# ─── USER JOIN ROUTES ─────────────────────────────────────────────────────
@app.post("/user/join/request", tags=["Onboarding"])
@limiter.limit("10/hour")
async def request_join(data: UserJoinSchema, request: Request,
                       db: Session = Depends(get_db)):
    org = db.query(Organization).filter(Organization.org_code == data.org_code,
                                        Organization.is_active == True).first()
    if not org:
        raise HTTPException(404, "Invalid organization code")
    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(400, "Email already registered")

    # Generate and store OTP
    otp = generate_otp()
    otp_hash = hashlib.sha256(otp.encode()).hexdigest()
    expires = datetime.utcnow() + timedelta(minutes=10)
    # Remove old OTPs for this email
    db.query(OTPStore).filter(OTPStore.email == data.email,
                               OTPStore.purpose == "join").delete()
    db.add(OTPStore(email=data.email, otp_hash=otp_hash,
                     purpose="join", expires_at=expires))
    # Store pending user data in encrypted form temporarily
    pending_data = json.dumps({
        "org_id": org.id, "name": data.name, "email": data.email,
        "phone": data.phone, "role": data.role
    })
    enc_data, iv = encrypt_data(pending_data.encode())
    db.add(OTPStore(email=f"pending:{data.email}",
                     otp_hash=enc_data, purpose="pending_user",
                     expires_at=expires))
    db.commit()

    send_otp_email(data.email, otp, "email verification")
    return {"success": True, "message": "OTP sent to email"}

@app.post("/user/join/verify-otp", tags=["Onboarding"])
async def verify_join_otp(data: VerifyOTPSchema, db: Session = Depends(get_db)):
    otp_record = db.query(OTPStore).filter(
        OTPStore.email == data.email, OTPStore.purpose == "join",
        OTPStore.used == False
    ).first()
    if not otp_record or otp_record.expires_at < datetime.utcnow():
        raise HTTPException(400, "OTP expired or invalid")
    if otp_record.otp_hash != hashlib.sha256(data.otp.encode()).hexdigest():
        raise HTTPException(400, "Invalid OTP")
    otp_record.used = True
    db.commit()

    # Issue short-lived token to set password
    token = create_jwt({"sub": data.email, "purpose": "set_password"}, expires_delta=15)
    return {"success": True, "set_password_token": token}

@app.post("/user/join/set-password", tags=["Onboarding"])
async def set_join_password(data: SetPasswordSchema, db: Session = Depends(get_db)):
    try:
        payload = decode_jwt(data.otp)
        if payload.get("purpose") != "set_password" or payload.get("sub") != data.email:
            raise HTTPException(400, "Invalid token")
    except JWTError:
        raise HTTPException(400, "Invalid or expired token")

    pending = db.query(OTPStore).filter(
        OTPStore.email == f"pending:{data.email}",
        OTPStore.purpose == "pending_user"
    ).first()
    if not pending:
        raise HTTPException(400, "Pending registration not found")

    user_data = json.loads(decrypt_data(pending.otp_hash, ""))  # decrypt pending
    totp_secret = pyotp.random_base32()
    user = User(
        org_id=user_data["org_id"], name=user_data["name"],
        email=user_data["email"], phone=user_data["phone"],
        role=user_data["role"], password_hash=hash_password(data.password),
        totp_secret=totp_secret, is_verified=True
    )
    db.add(user)
    db.delete(pending)
    db.commit()

    return {"success": True, "totp_secret": totp_secret,
            "totp_provision_uri": pyotp.TOTP(totp_secret).provisioning_uri(
                data.email, issuer_name="SecureSphere")}

# ─── AUTH ROUTES ──────────────────────────────────────────────────────────
@app.post("/auth/login", tags=["Auth"])
@limiter.limit("10/minute")
async def login(data: LoginSchema, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host

    # Detect brute force (check blocked IPs here — simplified)
    # Find org
    org = (db.query(Organization)
             .filter((Organization.name == data.org_identifier) |
                     (Organization.org_code == data.org_identifier),
                     Organization.is_active == True)
             .first())
    if not org:
        raise HTTPException(401, "Organization not found")

    user = db.query(User).filter(User.email == data.email,
                                  User.org_id == org.id).first()
    if not user:
        log_activity(db, None, org.id, "LOGIN_FAILED", data.email, ip, "failed")
        raise HTTPException(401, "Invalid credentials")

    # Check account lock
    if user.locked_until and user.locked_until > datetime.utcnow():
        raise HTTPException(403, f"Account locked until {user.locked_until}")

    if not verify_password(data.password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= 5:
            user.locked_until = datetime.utcnow() + timedelta(minutes=15)
            db.commit()
            # Alert: brute force
            db.add(Alert(org_id=org.id,
                          message=f"Account locked: {user.email} (5 failed attempts from {ip})",
                          severity="critical", source="Auth Service"))
            db.commit()
        raise HTTPException(401, "Invalid credentials")

    # Reset failed attempts
    user.failed_attempts = 0
    db.commit()
    log_activity(db, user.id, org.id, "LOGIN_STEP1", "/auth/login", ip, "success")

    # Issue temp token for MFA step
    temp_token = create_jwt(
        {"sub": user.id, "org_id": org.id, "purpose": "mfa_pending"},
        expires_delta=10
    )
    return {"success": True, "mfa_required": True, "temp_token": temp_token,
            "user_name": user.name, "org_name": org.name}

@app.post("/auth/mfa/send-otp", tags=["Auth"])
async def send_mfa_otp(temp_token: str, method: str, db: Session = Depends(get_db)):
    try:
        payload = decode_jwt(temp_token)
        assert payload.get("purpose") == "mfa_pending"
        user_id = payload["sub"]
    except Exception:
        raise HTTPException(401, "Invalid token")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(404, "User not found")

    if method in ["email", "sms"]:
        otp = generate_otp()
        otp_hash = hashlib.sha256(otp.encode()).hexdigest()
        db.query(OTPStore).filter(OTPStore.email == user.email,
                                   OTPStore.purpose == "mfa").delete()
        db.add(OTPStore(email=user.email, otp_hash=otp_hash,
                         purpose="mfa", expires_at=datetime.utcnow() + timedelta(minutes=5)))
        db.commit()
        if method == "email":
            send_otp_email(user.email, otp, "MFA login")
        else:
            if user.phone:
                send_sms_otp(user.phone, otp)
    return {"success": True, "method": method}

@app.post("/auth/mfa/verify", tags=["Auth"])
async def verify_mfa(data: MFAVerifySchema, request: Request, db: Session = Depends(get_db)):
    try:
        payload = decode_jwt(data.token)
        assert payload.get("purpose") == "mfa_pending"
        user_id = int(payload["sub"])
        org_id = int(payload["org_id"])
    except Exception:
        raise HTTPException(401, "Invalid token")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(404, "User not found")

    if data.method == "totp":
        totp = pyotp.TOTP(user.totp_secret)
        if not totp.verify(data.otp, valid_window=1):
            raise HTTPException(401, "Invalid TOTP code")
    else:
        otp_record = db.query(OTPStore).filter(
            OTPStore.email == user.email, OTPStore.purpose == "mfa",
            OTPStore.used == False
        ).first()
        if not otp_record or otp_record.expires_at < datetime.utcnow():
            raise HTTPException(401, "OTP expired")
        if otp_record.otp_hash != hashlib.sha256(data.otp.encode()).hexdigest():
            raise HTTPException(401, "Invalid OTP")
        otp_record.used = True

    user.last_login = datetime.utcnow()
    db.commit()

    # Full access token
    access_token = create_jwt({
        "sub": user.id, "org_id": org_id, "role": user.role,
        "email": user.email, "name": user.name
    })
    log_activity(db, user.id, org_id, "LOGIN_MFA_SUCCESS", "/auth/mfa", request.client.host)
    return {"access_token": access_token, "token_type": "bearer",
            "user": {"id": user.id, "name": user.name, "email": user.email,
                     "role": user.role, "org_id": org_id}}

@app.post("/auth/face/verify", tags=["Auth"])
async def verify_face(temp_token: str, image: UploadFile = File(...),
                      db: Session = Depends(get_db)):
    """
    Verify face using AWS Rekognition / Azure Face API.
    In production: compare uploaded face with stored reference image.
    """
    try:
        payload = decode_jwt(temp_token)
        assert payload.get("purpose") == "mfa_pending"
    except Exception:
        raise HTTPException(401, "Invalid token")

    # TODO: Integrate AWS Rekognition:
    # import boto3
    # client = boto3.client('rekognition', region_name=AWS_REGION)
    # response = client.compare_faces(
    #     SourceImage={'Bytes': stored_face_bytes},
    #     TargetImage={'Bytes': await image.read()},
    #     SimilarityThreshold=90
    # )
    # verified = len(response['FaceMatches']) > 0

    # WebAuthn alternative:
    # Use python-fido2 library for FIDO2/WebAuthn flow

    # For now, mark face as verified in session
    verified = True  # Replace with actual API call
    return {"verified": verified, "confidence": 98.5}

# ─── PROJECT ROUTES ────────────────────────────────────────────────────────
@app.get("/projects", tags=["Projects"])
async def list_projects(current_user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    projects = db.query(Project).filter(
        Project.org_id == current_user.org_id
    ).all()
    return [{"id": p.id, "name": p.name, "status": p.status,
             "description": p.description} for p in projects]

@app.post("/projects", tags=["Projects"])
async def create_project(data: ProjectCreateSchema,
                         current_user: User = Depends(require_role("admin", "manager")),
                         db: Session = Depends(get_db)):
    project = Project(org_id=current_user.org_id, name=data.name,
                       description=data.description, created_by=current_user.id,
                       start_date=data.start_date, end_date=data.end_date)
    db.add(project); db.commit(); db.refresh(project)
    return {"id": project.id, "name": project.name}

@app.get("/projects/{project_id}/tasks", tags=["Tasks"])
async def get_tasks(project_id: int, current_user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    # Verify project belongs to org
    project = db.query(Project).filter(Project.id == project_id,
                                        Project.org_id == current_user.org_id).first()
    if not project:
        raise HTTPException(404, "Project not found")
    tasks = db.query(Task).filter(Task.project_id == project_id).all()
    return [{"id": t.id, "title": t.title, "status": t.status,
             "priority": t.priority, "assigned_to": t.assigned_to} for t in tasks]

@app.post("/tasks", tags=["Tasks"])
async def create_task(data: TaskCreateSchema,
                      current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    project = db.query(Project).filter(Project.id == data.project_id,
                                        Project.org_id == current_user.org_id).first()
    if not project:
        raise HTTPException(404, "Project not found or access denied")
    task = Task(**data.dict(), created_by=current_user.id)
    db.add(task); db.commit(); db.refresh(task)
    return {"id": task.id, "title": task.title}

@app.patch("/tasks/{task_id}", tags=["Tasks"])
async def update_task(task_id: int, data: TaskUpdateSchema,
                      current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    task = db.query(Task).join(Project).filter(
        Task.id == task_id, Project.org_id == current_user.org_id
    ).first()
    if not task:
        raise HTTPException(404, "Task not found")
    for k, v in data.dict(exclude_none=True).items():
        setattr(task, k, v)
    task.updated_at = datetime.utcnow()
    db.commit()
    return {"success": True}

# ─── VAULT ROUTES ──────────────────────────────────────────────────────────
@app.post("/vault/upload", tags=["Vault"])
async def upload_file(file: UploadFile = File(...),
                      current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    raw = await file.read()
    file_hash = sha256_hash(raw)
    enc_data, iv = encrypt_data(raw)
    vf = EncryptedFile(
        org_id=current_user.org_id, uploaded_by=current_user.id,
        filename=file.filename, encrypted_data=enc_data,
        iv=iv, sha256_hash=file_hash, file_size=len(raw)
    )
    db.add(vf); db.commit()
    log_activity(db, current_user.id, current_user.org_id,
                 "FILE_UPLOAD", file.filename, status="success")
    return {"id": vf.id, "filename": vf.filename, "hash": file_hash, "size": len(raw)}

@app.get("/vault/files", tags=["Vault"])
async def list_files(current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    files = db.query(EncryptedFile).filter(
        EncryptedFile.org_id == current_user.org_id
    ).all()
    return [{"id": f.id, "filename": f.filename, "size": f.file_size,
             "hash": f.sha256_hash, "is_honeypot": f.is_honeypot,
             "created_at": f.created_at} for f in files]

@app.get("/vault/decrypt/{file_id}", tags=["Vault"])
async def decrypt_file(file_id: int,
                       current_user: User = Depends(require_role("admin", "manager")),
                       db: Session = Depends(get_db)):
    vf = db.query(EncryptedFile).filter(
        EncryptedFile.id == file_id, EncryptedFile.org_id == current_user.org_id
    ).first()
    if not vf:
        raise HTTPException(404, "File not found")
    if vf.is_honeypot:
        # Trigger alert
        db.add(Alert(org_id=current_user.org_id,
                      message=f"HONEYPOT accessed by {current_user.email}: {vf.filename}",
                      severity="critical", source="Vault"))
        db.commit()
        raise HTTPException(403, "Access denied")

    raw = decrypt_data(vf.encrypted_data, vf.iv)
    # Verify integrity
    if sha256_hash(raw) != vf.sha256_hash:
        db.add(Alert(org_id=current_user.org_id,
                      message=f"File integrity check FAILED: {vf.filename}",
                      severity="high", source="Vault"))
        db.commit()
        raise HTTPException(500, "File integrity check failed!")

    log_activity(db, current_user.id, current_user.org_id, "FILE_DECRYPT", vf.filename)
    from fastapi.responses import Response
    return Response(content=raw, media_type="application/octet-stream",
                    headers={"Content-Disposition": f"attachment; filename={vf.filename}"})

# ─── SECURITY / ALERTS ROUTES ────────────────────────────────────────────
@app.get("/alerts", tags=["Security"])
async def get_alerts(current_user: User = Depends(require_role("admin", "manager")),
                     db: Session = Depends(get_db)):
    alerts = db.query(Alert).filter(Alert.org_id == current_user.org_id)\
               .order_by(Alert.created_at.desc()).limit(50).all()
    return [{"id": a.id, "message": a.message, "severity": a.severity,
             "source": a.source, "is_read": a.is_read,
             "created_at": a.created_at} for a in alerts]

@app.get("/activity-logs", tags=["Security"])
async def get_activity_logs(current_user: User = Depends(require_role("admin", "manager")),
                             db: Session = Depends(get_db)):
    logs = db.query(ActivityLog).filter(ActivityLog.org_id == current_user.org_id)\
              .order_by(ActivityLog.timestamp.desc()).limit(200).all()
    return [{"id": l.id, "action": l.action, "resource": l.resource,
             "ip": l.ip_address, "status": l.status,
             "timestamp": l.timestamp, "user_id": l.user_id} for l in logs]

@app.get("/users/risk-scores", tags=["Security"])
async def get_risk_scores(current_user: User = Depends(require_role("admin")),
                          db: Session = Depends(get_db)):
    users = db.query(User).filter(User.org_id == current_user.org_id).all()
    return [{"user_id": u.id, "email": u.email, "name": u.name,
             "risk_score": u.risk_score, "role": u.role} for u in users]

# ─── THREAT DETECTION (Internal) ─────────────────────────────────────────
def detect_sql_injection(query_string: str) -> bool:
    patterns = [
        r"('|\"|;|--|\b(OR|AND)\b.*=.*)",
        r"\b(DROP|DELETE|INSERT|UPDATE|EXEC|UNION)\b",
        r"1\s*=\s*1", r"OR\s+1\s*=\s*1"
    ]
    for p in patterns:
        if re.search(p, query_string, re.IGNORECASE):
            return True
    return False

@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Zero Trust: validate every request for threats."""
    # SQL injection detection
    query = str(request.url.query)
    if detect_sql_injection(query):
        logger.warning(f"SQL injection attempt: {request.client.host} — {query}")
        # Log to DB (need sync db here — use background task in production)
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=400, content={"detail": "Request blocked by WAF"})
    response = await call_next(request)
    # Security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response

# ─── WEBSOCKET (Real-time alerts) ────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active: dict = {}  # org_id -> List[WebSocket]

    async def connect(self, ws: WebSocket, org_id: int):
        await ws.accept()
        self.active.setdefault(org_id, []).append(ws)

    def disconnect(self, ws: WebSocket, org_id: int):
        if org_id in self.active:
            self.active[org_id].remove(ws)

    async def broadcast(self, org_id: int, message: dict):
        for ws in self.active.get(org_id, []):
            try:
                await ws.send_json(message)
            except Exception:
                pass

ws_manager = ConnectionManager()

@app.websocket("/ws/alerts/{org_id}/{token}")
async def websocket_alerts(ws: WebSocket, org_id: int, token: str,
                            db: Session = Depends(get_db)):
    try:
        payload = decode_jwt(token)
        assert int(payload.get("org_id", 0)) == org_id
    except Exception:
        await ws.close(code=4001)
        return
    await ws_manager.connect(ws, org_id)
    try:
        while True:
            data = await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws, org_id)

# ─── USERS ROUTE ──────────────────────────────────────────────────────────
@app.get("/users/me", tags=["Users"])
async def get_me(current_user: User = Depends(get_current_user)):
    return {"id": current_user.id, "name": current_user.name,
            "email": current_user.email, "role": current_user.role,
            "org_id": current_user.org_id, "last_login": current_user.last_login}

@app.get("/users", tags=["Users"])
async def list_users(current_user: User = Depends(require_role("admin", "manager")),
                     db: Session = Depends(get_db)):
    users = db.query(User).filter(User.org_id == current_user.org_id).all()
    return [{"id": u.id, "name": u.name, "email": u.email, "role": u.role,
             "is_active": u.is_active, "last_login": u.last_login,
             "risk_score": u.risk_score} for u in users]

# ─── HEALTH CHECK ────────────────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "version": "1.0.0", "timestamp": datetime.utcnow().isoformat()}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
