
import os
import sqlite3
from contextlib import asynccontextmanager
from hmac import compare_digest

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, EmailStr, Field

from .crypto import derive_key
from .users import (change_password, create_user, get_audit_log, get_user, log_retrieval,
                    unlock_as_escrow, unlock_own_private_key)

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@example.com")
DEV_PASSWORD = "admin-password"  # used only if ADMIN_PASSWORD is not set; for local demos


@asynccontextmanager
async def lifespan(app: FastAPI):
    """At startup, create the escrow administrator if it doesn't exist yet,
    so that `uv run fastapi dev main.py` works with no extra setup."""
    if get_user(ADMIN_EMAIL) is None:
        password = os.environ.get("ADMIN_PASSWORD", DEV_PASSWORD)
        create_user(ADMIN_EMAIL, password, is_admin=True)
        if password == DEV_PASSWORD:
            print(f"'{DEV_PASSWORD}'. Set ADMIN_PASSWORD.")
    yield

app = FastAPI(title="Key Escrow Service", lifespan=lifespan)

basic_auth = HTTPBasic()  # FastAPI reads the Authorization header (401 if missing)


def current_user(creds: HTTPBasicCredentials = Depends(basic_auth)):
    """Return the caller's user row if the password is right, otherwise 401."""
    user = get_user(creds.username.lower())
    candidate = derive_key(creds.password, user["password_salt"] if user else bytes(16))
    if not user or not compare_digest(candidate, user["password_hash"]):  # constant-time compare
        raise HTTPException(401, "Invalid email or password", headers={"WWW-Authenticate": "Basic"})
    return user

# ENDPOINTS
@app.get("/")
def root():
    return {"status": "ok"}

class RegisterRequest(BaseModel):
    email: EmailStr  
    password: str = Field(min_length=8, max_length=128)

@app.post("/register", status_code=201)
def register(body: RegisterRequest):
    """Register with JSON {"email": "...", "password": "..."}."""
    email = body.email.lower()
    try:
        create_user(email, body.password)
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Email already registered")
    except LookupError:
        raise HTTPException(503, "Escrow administrator is missing")
    return {"email": email, "message": "Registered. Key pair generated and escrowed."}

@app.get("/users/{email}/public-key", dependencies=[Depends(current_user)])
def get_public_key(email: str):
    """Any registered user (who proves their identity) may look up a public key."""
    target = get_user(email.lower())
    if target is None:
        raise HTTPException(404, "No such user")
    return {"email": target["email"], "public_key": target["public_key_pem"]}

@app.get("/users/{email}/private-key")
def get_private_key(email: str, me=Depends(current_user), creds: HTTPBasicCredentials = Depends(basic_auth)):
    """Only the owner, or the escrow administrator, may retrieve a private key."""
    email = email.lower()
    if me["email"] != email and not me["is_admin"]:
        raise HTTPException(403, "You may only retrieve your own private key")
    target = get_user(email)
    if target is None:
        raise HTTPException(404, "No such user")
    try:
        if me["email"] == email:
            pem = unlock_own_private_key(me, creds.password)
        else:
            pem = unlock_as_escrow(me, creds.password, target)
    except InvalidTag:  
        raise HTTPException(500, "Stored key failed its integrity check")
    log_retrieval(me["email"], email)
    return {"email": email, "private_key": pem.decode()}

class ChangePasswordRequest(BaseModel):
    new_password: str = Field(min_length=8, max_length=128)

@app.put("/users/me/password")
def update_password(body: ChangePasswordRequest, me=Depends(current_user),
                    creds: HTTPBasicCredentials = Depends(basic_auth)):
    """Change your password (send the current one via Basic auth). Only the
    password-wrapped DEK is redone; the key pair and escrow copy are unchanged."""
    change_password(me, creds.password, body.new_password)
    return {"email": me["email"], "message": "Password changed. Private key re-wrapped."}

@app.get("/users/me/audit")
def my_audit_log(me=Depends(current_user)):
    """See every time your private key was retrieved, including by the escrow admin."""
    return get_audit_log(me["email"])

@app.get("/audit")
def full_audit_log(me=Depends(current_user)):
    """Admin only: the full audit log of private key retrievals."""
    if not me["is_admin"]:
        raise HTTPException(403, "Admin only")
    return get_audit_log()
