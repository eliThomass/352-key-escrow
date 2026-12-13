
# Print what the server stores for each user, to show that every user has a
# key pair and that private keys are only stored encrypted.


#    uv run python show_storage.py [path/to/escrow.db]

import os
import sqlite3
import sys

ENCRYPTED = ("private_key_enc", "dek_wrapped_user", "dek_wrapped_escrow")

db_path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("ESCROW_DB", "escrow.db")
conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)  # read-only; errors if missing
conn.row_factory = sqlite3.Row

for row in conn.execute("SELECT * FROM users ORDER BY created_at"):
    print(f"=== {row['email']}{' (admin)' if row['is_admin'] else ''} ===")
    print(row["public_key_pem"].strip())
    for col in ENCRYPTED:
        blob = row[col]
        print(f"{col:>18}: {blob[:24].hex()}... ({len(blob)} bytes)")
    print()
