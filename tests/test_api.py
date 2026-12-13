from cryptography.hazmat.primitives import serialization

from conftest import ADMIN
from key_escrow import db

BOB = ("bob@example.com", "bob-password")


def register(client, creds):
    return client.post("/register", json={"email": creds[0], "password": creds[1]})


def private_key(client, email, auth):
    return client.get(f"/users/{email}/private-key", auth=auth)


def test_register_duplicate_email(client, alice):
    assert register(client, alice).status_code == 409


def test_wrong_password_rejected(client, alice):
    assert private_key(client, alice[0], (alice[0], "wrong-password")).status_code == 401


def test_keys_form_a_pair(client, alice):
    """The private key we get back matches the published public key."""
    pub = client.get(f"/users/{alice[0]}/public-key", auth=alice).json()["public_key"]
    priv = private_key(client, alice[0], alice).json()["private_key"]
    derived = serialization.load_pem_private_key(priv.encode(), None).public_key()
    assert derived.public_bytes(serialization.Encoding.PEM,
                                serialization.PublicFormat.SubjectPublicKeyInfo).decode() == pub


def test_user_can_look_up_another_users_public_key(client, alice):
    register(client, BOB)
    r = client.get(f"/users/{BOB[0]}/public-key", auth=alice)
    assert r.status_code == 200
    assert r.json()["public_key"].startswith("-----BEGIN PUBLIC KEY-----")


def test_private_keys_encrypted_at_rest(client, alice):
    """Neither the private key nor the password appears anywhere in the database file."""
    priv = private_key(client, alice[0], alice).json()["private_key"]
    raw = db.DB_PATH.read_bytes()
    assert b"BEGIN PUBLIC KEY" in raw  # sanity check: this is the database Alice is in
    assert b"PRIVATE KEY" not in raw
    assert priv.encode() not in raw
    assert alice[1].encode() not in raw


def test_user_cannot_read_someone_elses_key(client, alice):
    register(client, BOB)
    assert private_key(client, alice[0], BOB).status_code == 403


def test_escrow_admin_recovers_same_key(client, alice):
    """The whole point of escrow: the admin gets exactly the user's key."""
    own = private_key(client, alice[0], alice).json()["private_key"]
    recovered = private_key(client, alice[0], ADMIN).json()["private_key"]
    assert recovered == own


def test_change_password_keeps_key(client, alice):
    before = private_key(client, alice[0], alice).json()["private_key"]
    r = client.put("/users/me/password", json={"new_password": "brand-new-password"}, auth=alice)
    assert r.status_code == 200

    new = (alice[0], "brand-new-password")
    assert private_key(client, alice[0], alice).status_code == 401  # old password is dead
    assert private_key(client, alice[0], new).json()["private_key"] == before
    assert private_key(client, alice[0], ADMIN).json()["private_key"] == before  # escrow still works


def test_audit_log_records_escrow_recovery(client, alice):
    private_key(client, alice[0], alice)
    private_key(client, alice[0], ADMIN)

    mine = client.get("/users/me/audit", auth=alice).json()
    assert [e["action"] for e in mine] == ["escrow_recovery", "self_retrieval"]
    assert mine[0]["actor_email"] == ADMIN[0]


def test_full_audit_log_is_admin_only(client, alice):
    assert client.get("/audit", auth=alice).status_code == 403
    assert client.get("/audit", auth=ADMIN).status_code == 200
