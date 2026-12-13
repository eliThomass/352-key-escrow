# 352-key-escrow
A key escrow project built for CPSC 352 - Cryptography.

Built with FastAPI and the cryptography library from Python.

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

To see what the server stores (each user's public key, and the private key only as ciphertext):

```sh
uv run python show_storage.py
```
