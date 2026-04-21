# 🔐 Secure Authentication System

A production-ready authentication backend built with **Flask**, **PyJWT**, **bcrypt**, and **PostgreSQL**.

---

## Architecture Overview

```
auth-system/
├── backend/
│   ├── app.py          # Main Flask application & all API routes
│   ├── config.py       # Centralized configuration via environment variables
│   ├── schema.sql      # PostgreSQL DDL (tables, indexes, triggers)
│   ├── tests.py        # pytest test suite (mocked DB)
│   ├── requirements.txt
│   └── .env.example    # Environment variable template
└── frontend/
    └── index.html      # Single-file UI demo (no build step)
```

---

## Security Features

| Feature | Implementation |
|---|---|
| Password hashing | bcrypt with `rounds=12` adaptive cost |
| Access tokens | JWT HS256, 15-minute expiry |
| Refresh tokens | JWT HS256, 7-day expiry, stored in DB |
| Token rotation | Refresh invalidated on every use |
| Rate limiting | 5 failed attempts → 15-min lockout per email/IP |
| Logout | Refresh token revoked server-side |
| Password change | Revokes all active sessions |
| Input validation | Email regex, password complexity, field-level errors |
| Audit log | Every login attempt (success/fail) recorded with IP |

---

## Quick Start

### 1. Set up PostgreSQL

```bash
createdb auth_db
psql -U postgres -d auth_db -f backend/schema.sql
```

### 2. Configure environment

```bash
cd backend
cp .env.example .env
# Edit .env — generate secrets with:
python -c "import secrets; print(secrets.token_hex(64))"
```

### 3. Install & run backend

```bash
pip install -r requirements.txt
python app.py
# Flask starts on http://localhost:5000
```

### 4. Open the frontend

Open `frontend/index.html` directly in a browser — no build step needed.

---

## API Reference

### POST `/api/auth/register`

```json
// Request
{ "username": "alice", "email": "alice@example.com", "password": "Alice@1234" }

// Response 201
{
  "user": { "id": "uuid", "username": "alice", "email": "alice@example.com" },
  "access_token": "eyJ...",
  "refresh_token": "eyJ..."
}
```

### POST `/api/auth/login`

```json
// Request
{ "email": "alice@example.com", "password": "Alice@1234" }

// Response 200 — same shape as register
// Response 429 — rate limited
// Response 401 — invalid credentials
```

### POST `/api/auth/refresh`

```json
// Request
{ "refresh_token": "eyJ..." }

// Response 200
{ "access_token": "eyJ...", "refresh_token": "eyJ..." }
```

### POST `/api/auth/logout` *(requires Authorization header)*

```json
// Request
{ "refresh_token": "eyJ..." }

// Response 200
{ "message": "Logged out successfully." }
```

### GET `/api/user/profile` *(requires Authorization header)*

```json
// Response 200
{
  "user": {
    "id": "uuid", "username": "alice", "email": "alice@example.com",
    "created_at": "2025-01-01T00:00:00Z", "last_login": "2025-04-17T10:30:00Z"
  }
}
```

### PUT `/api/user/change-password` *(requires Authorization header)*

```json
// Request
{ "current_password": "Alice@1234", "new_password": "NewPass@5678" }

// Response 200
{ "message": "Password updated. Please log in again." }
```

All protected routes require:
```
Authorization: Bearer <access_token>
```

---

## Password Requirements

- Minimum 8 characters
- At least one uppercase letter (A–Z)
- At least one lowercase letter (a–z)
- At least one digit (0–9)
- At least one special character (`!@#$%^&*` etc.)

---

## Running Tests

```bash
cd backend
pip install pytest
pytest tests.py -v
```

The test suite mocks all database calls so no real DB is needed.

---

## Token Flow

```
┌────────┐   POST /login   ┌─────────┐
│ Client │ ──────────────► │  Flask  │
│        │ ◄────────────── │         │
│        │  access_token   │         │
│        │  refresh_token  └─────────┘
│        │
│        │  GET /profile (Authorization: Bearer <access_token>)
│        │ ──────────────► validate JWT → 200 OK
│        │
│        │  (15 min later — access token expires)
│        │
│        │  POST /refresh { refresh_token }
│        │ ──────────────► revoke old RT, issue new AT + RT
│        │ ◄────────────── new access_token + new refresh_token
└────────┘
```

---

## Production Checklist

- [ ] Set strong random values for `JWT_SECRET`, `JWT_REFRESH_SECRET`, `SECRET_KEY`
- [ ] Use `FLASK_DEBUG=false`
- [ ] Serve behind HTTPS (Nginx + certbot)
- [ ] Restrict `CORS` origins to your frontend domain
- [ ] Schedule `SELECT purge_expired_tokens();` via pg_cron or cron
- [ ] Consider using Redis for token revocation at scale
- [ ] Enable PostgreSQL SSL (`sslmode=require`)
