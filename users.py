"""User accounts: lookup, REGISTRATION, and unlocking private keys.
Each function opens (and closes) its own database connection."""
import os
from contextlib import closing

from . import crypto
from .db import connect


def get_user(email: str):
    """The user's row, or None if there is no such email."""
    with closing(connect()) as conn:
        return conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def create_user(email: str, password: str, is_admin: bool = False) -> None:
    """Register: make keys, encrypt the private key, store it all.
    Raises sqlite3.IntegrityError if the email is taken, LookupError if there
    is no escrow administrator yet."""
    # Step 1: the server generates the key pair. (It makes the private key, so it
    # can escrow it. That is the point of the project.)
    public_pem, private_pem = crypto.generate_keypair()

    # `with ... , conn` closes the connection AND commits (or rolls back on error).
    with closing(connect()) as conn, conn:
        # Step 2: find the escrow public key = the administrator's public key.
        # The first account (the admin) IS the escrow, so it uses its own.
        admin = conn.execute("SELECT public_key_pem FROM users WHERE is_admin = 1").fetchone()
        escrow_pem = public_pem if is_admin else (admin["public_key_pem"] if admin else None)
        if escrow_pem is None:
            raise LookupError("no escrow administrator exists yet")

        # Step 3: encrypt the private key with a fresh random DEK (the "envelope").
        dek = crypto.new_dek()
        private_key_enc = crypto.seal(dek, private_pem, email)

        # Step 4: lock the DEK with a key derived from the password (KEK), so
        # only someone who knows the password can unlock it.
        kek_salt = os.urandom(16)
        dek_wrapped_user = crypto.seal(crypto.derive_key(password, kek_salt), dek, email)

        # Step 5: lock a second copy of the DEK with the escrow public key, so
        # the administrator can recover this user's private key.
        dek_wrapped_escrow = crypto.wrap_with_public_key(escrow_pem, dek)

        # Step 6: store a salted hash of the password (never the password) for
        # login. This salt is separate from kek_salt on purpose.
        password_salt = os.urandom(16)
        password_hash = crypto.derive_key(password, password_salt)

        # Step 7: save everything.
        conn.execute(
            """INSERT INTO users (email, is_admin, password_salt, password_hash, public_key_pem,
                                  private_key_enc, kek_salt, dek_wrapped_user, dek_wrapped_escrow)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (email, int(is_admin), password_salt, password_hash, public_pem,
             private_key_enc, kek_salt, dek_wrapped_user, dek_wrapped_escrow))


def unlock_own_private_key(user, password: str) -> bytes:
    """User path: password -> KEK -> DEK -> private key."""
    kek = crypto.derive_key(password, user["kek_salt"])
    dek = crypto.unseal(kek, user["dek_wrapped_user"], user["email"])
    return crypto.unseal(dek, user["private_key_enc"], user["email"])


def unlock_as_escrow(admin, admin_password: str, target) -> bytes:
    """Escrow path: admin's private key -> target's DEK -> target's private key."""
    escrow_private_pem = unlock_own_private_key(admin, admin_password)
    dek = crypto.unwrap_with_private_key(escrow_private_pem, target["dek_wrapped_escrow"])
    return crypto.unseal(dek, target["private_key_enc"], target["email"])


def change_password(user, old_password: str, new_password: str) -> None:
    """Re-wrap the DEK under a new password. This is the payoff of envelope
    encryption: the private key and the escrow's copy of the DEK never change,
    only the small password-wrapped DEK and the login hash are replaced."""
    old_kek = crypto.derive_key(old_password, user["kek_salt"])
    dek = crypto.unseal(old_kek, user["dek_wrapped_user"], user["email"])

    kek_salt = os.urandom(16)
    dek_wrapped_user = crypto.seal(crypto.derive_key(new_password, kek_salt), dek, user["email"])
    password_salt = os.urandom(16)
    password_hash = crypto.derive_key(new_password, password_salt)

    with closing(connect()) as conn, conn:
        conn.execute(
            """UPDATE users SET kek_salt = ?, dek_wrapped_user = ?, password_salt = ?, password_hash = ?
               WHERE email = ?""",
            (kek_salt, dek_wrapped_user, password_salt, password_hash, user["email"]))


def log_retrieval(actor_email: str, target_email: str) -> None:
    """Record a private key retrieval in the audit log."""
    action = "self_retrieval" if actor_email == target_email else "escrow_recovery"
    with closing(connect()) as conn, conn:
        conn.execute("INSERT INTO audit_log (actor_email, target_email, action) VALUES (?, ?, ?)",
                     (actor_email, target_email, action))


def get_audit_log(target_email: str | None = None) -> list[dict]:
    """All audit entries, or only those about one user's key, newest first."""
    query = "SELECT actor_email, target_email, action, created_at FROM audit_log"
    params: tuple = ()
    if target_email is not None:
        query += " WHERE target_email = ?"
        params = (target_email,)
    with closing(connect()) as conn:
        return [dict(row) for row in conn.execute(query + " ORDER BY id DESC", params)]
