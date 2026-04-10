# ═══════════════════════════════════════════════════
#  SecureSphere – Environment Configuration
#  Copy to .env and fill in your real API keys
# ═══════════════════════════════════════════════════

# ── DATABASE ──────────────────────────────────────
DATABASE_URL=postgresql+asyncpg://user:password@localhost:5432/securesphere
# Production: AWS RDS / PlanetScale / Supabase
# DATABASE_URL=postgresql+asyncpg://user:pass@your-rds.amazonaws.com:5432/securesphere

# ── JWT SECURITY ─────────────────────────────────
JWT_SECRET=your-super-secret-jwt-key-minimum-32-chars
# Generate: python -c "import secrets; print(secrets.token_hex(32))"

# ── MASTER ENCRYPTION KEY (AES-256) ───────────────
# Store in AWS KMS / Azure Key Vault in production!
MASTER_ENC_KEY=your-base64-encoded-32-byte-key
# Generate: python -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"

# ── SENDGRID (Email) ──────────────────────────────
SENDGRID_API_KEY=SG.your-sendgrid-api-key-here
EMAIL_FROM=noreply@yourdomain.com
# Get free key: https://app.sendgrid.com/settings/api_keys

# ── TWILIO (SMS OTP) ──────────────────────────────
TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
TWILIO_AUTH_TOKEN=your-auth-token-here
TWILIO_PHONE_FROM=+1234567890
# Get credentials: https://console.twilio.com/

# ── AWS (Face Recognition + S3) ───────────────────
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_REGION=us-east-1
AWS_S3_BUCKET=securesphere-vault
# AWS Rekognition face collection
AWS_REKOGNITION_COLLECTION=securesphere-faces

# ── AZURE (Alternative Face API) ──────────────────
# AZURE_FACE_API_KEY=your-azure-face-api-key
# AZURE_FACE_API_ENDPOINT=https://your-region.api.cognitive.microsoft.com/

# ── REDIS (Rate limiting + sessions) ─────────────
REDIS_URL=redis://localhost:6379
# Production: AWS ElastiCache / Redis Cloud

# ── FRONTEND URL ──────────────────────────────────
FRONTEND_URL=http://localhost:3000
# Production: https://your-app.vercel.app

---
# ═══════════════════════════════════════════════════
#  DEPLOYMENT GUIDE
# ═══════════════════════════════════════════════════

## QUICK START (Local Development)

### 1. Database Setup
```bash
createdb securesphere
psql -d securesphere -f schema.sql
```

### 2. Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install fastapi uvicorn sqlalchemy asyncpg python-jose[cryptography] \
            passlib[bcrypt] python-multipart sendgrid twilio pyotp \
            python-dotenv cryptography slowapi websockets boto3 Pillow
cp .env.example .env       # Fill in your API keys
uvicorn main:app --reload --port 8000
```

### 3. Frontend Setup
```bash
cd frontend
# Option A: Serve HTML directly
python -m http.server 3000
# Option B: Next.js (use frontend code as reference to build Next.js app)
npx create-next-app@latest securesphere-ui
# Copy components from index.html into React components
```

---

## PRODUCTION DEPLOYMENT

### Backend → Railway / Render / AWS EC2
```bash
# Dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

### Frontend → Vercel
```bash
npx vercel --prod
```

### Database → AWS RDS (PostgreSQL)
- Create RDS instance (db.t3.medium minimum)
- Enable encryption at rest
- Configure VPC security groups
- Update DATABASE_URL in environment

### Secrets → AWS Secrets Manager
```python
import boto3
client = boto3.client('secretsmanager', region_name='us-east-1')
secret = client.get_secret_value(SecretId='securesphere/production')
# Use instead of .env in production
```

---

## API ENDPOINTS SUMMARY

### Authentication
POST /org/register          Register new organization
GET  /org/verify/{code}     Verify organization code
POST /user/join/request     Request to join organization (sends OTP)
POST /user/join/verify-otp  Verify email OTP
POST /user/join/set-password Set password after OTP verification
POST /auth/login            Login (Step 1: credentials → temp token)
POST /auth/face/verify      Verify face (Step 2a: Face recognition)
POST /auth/mfa/send-otp     Send OTP via email/SMS (Step 2b)
POST /auth/mfa/verify       Verify OTP → get full JWT

### Projects (JWT required)
GET  /projects              List org projects
POST /projects              Create project (admin/manager)
GET  /projects/{id}/tasks   Get project tasks
POST /tasks                 Create task
PATCH /tasks/{id}           Update task status

### Vault (JWT required)
POST /vault/upload          Upload & encrypt file
GET  /vault/files           List encrypted files
GET  /vault/decrypt/{id}    Decrypt and download file (admin/manager)

### Security (JWT required, admin only)
GET  /alerts                Get security alerts
GET  /activity-logs         Get audit logs
GET  /users/risk-scores     Get user risk scores
GET  /users                 List organization users

### Real-time
WS   /ws/alerts/{org_id}/{token}   WebSocket for live alerts

---

## THIRD-PARTY INTEGRATIONS

### SendGrid (Email)
1. Create account at sendgrid.com
2. Verify sender domain
3. Create API key with "Mail Send" permission
4. Add SENDGRID_API_KEY to .env

### Twilio (SMS)
1. Create account at twilio.com
2. Get a phone number
3. Copy Account SID, Auth Token, Phone number
4. Add to .env

### AWS Rekognition (Face Recognition)
1. Create AWS account
2. Create IAM user with Rekognition permissions
3. Create face collection: aws rekognition create-collection --collection-id securesphere-faces
4. Add AWS credentials to .env

### Google Authenticator (TOTP)
- Already integrated via pyotp library
- On registration, provide user with:
  - totp_secret (for backup)  
  - QR code from provisioning_uri (scan with Google Authenticator)
- Generate QR: pip install qrcode; qrcode.make(provisioning_uri)

### WebAuthn (Face/Fingerprint)
- Frontend: Use @simplewebauthn/browser npm package
- Backend: pip install py_webauthn
- Replaces Face API for browser-native biometrics

---

## SECURITY CHECKLIST

✅ bcrypt password hashing (cost factor 12)
✅ JWT with expiry (8h access, rotate refresh)
✅ AES-256-GCM encryption for vault files
✅ SHA-256 file integrity verification
✅ Rate limiting (slowapi + Redis)
✅ SQL injection detection middleware
✅ Security headers (HSTS, CSP, X-Frame, etc.)
✅ Account lockout after 5 failed attempts
✅ OTP expiry (10 minutes)
✅ Row-Level Security in PostgreSQL
✅ CORS configured for allowed origins
✅ WebSocket auth with JWT
✅ Honeypot files with alert triggers
✅ Zero Trust: every request verified
✅ Audit logs for all sensitive actions
✅ Brute force detection + IP blocking
✅ TOTP (Google Authenticator) support
✅ Multi-tenant data isolation (org_id)
