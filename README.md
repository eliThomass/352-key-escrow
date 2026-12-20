# 352-key-escrow
A key escrow project built for CPSC 352 - Cryptography.

Built with FastAPI and the cryptography library from Python.

## Team

- Eli Thomas: FastAPI scaffold, database schema and connection, project layout cleanup, `show_storage.py`, and tests for public key lookup and encryption at rest.
- Kyle Tran: user registration, key generation and envelope encryption, login, and the public and private key endpoints.
- Manraj Chahal: audit log, password change, and the initial test suite.
- Steven Price: the presentation.

## Encryption

Private keys are stored with envelope encryption:

1. Each user's private key is encrypted with its own random data key (DEK).
2. The DEK is stored twice, encrypted each time as seen below
   - with a key derived from the user's password, so the user can decrypt their own private key;
   - with the escrow authority's public key, so an admin can recover any user's private key.

## Running

```sh
uv sync
uv run fastapi dev main.py
```

An admin account (`admin@example.com`) is created on first start, with the password from `ADMIN_PASSWORD` (default `admin-password`).

To see what the server stores (each user's public key, and the private key only as ciphertext):

```sh
uv run python show_storage.py
```

## Endpoints

All endpoints except `/` and `/register` use HTTP Basic auth (email + password).
The interactive docs at `http://127.0.0.1:8000/docs` let you try each one.

| Method | Path | Who | What it does |
|---|---|---|---|
| POST | `/register` | anyone | Create an account; the server generates and escrows a key pair |
| GET | `/users/{email}/public-key` | any user | Look up someone's public key |
| GET | `/users/{email}/private-key` | owner or admin | Unlock a private key (admin uses the escrow copy) |
| PUT | `/users/me/password` | any user | Change your password; only the password-wrapped DEK is redone |
| GET | `/users/me/audit` | any user | See every time your private key was retrieved |
| GET | `/audit` | admin | Full audit log of key retrievals |

## Audit log

Every private key retrieval is written to the `audit_log` table as either a
`self_retrieval` or an `escrow_recovery`. Users can check
whether the escrow admin has recovered their key.

## Tests

```sh
uv run pytest
```

Each test runs against its own temporary database, so `escrow.db` is never touched.
