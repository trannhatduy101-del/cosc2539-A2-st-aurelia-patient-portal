"""Database schema, seed data and AES-GCM field encryption (Layer 4 helpers).

The database is rebuilt from scratch every time the server starts, so each demo
run begins from the same known state. One database file per port keeps the
vulnerable and secure servers completely separate.
"""
import base64
import os
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

SCHEMA = """
CREATE TABLE users (
    id           INTEGER PRIMARY KEY,
    username     TEXT UNIQUE NOT NULL,
    password     TEXT NOT NULL,          -- plaintext (vulnerable) or scrypt hash (L4)
    role         TEXT NOT NULL CHECK (role IN ('doctor', 'patient')),
    display_name TEXT NOT NULL,
    patient_id   INTEGER,                -- set for patient accounts only
    totp_secret  TEXT                    -- base32 TOTP secret, doctors only (L3 second factor)
);
CREATE TABLE patients (
    id          INTEGER PRIMARY KEY,
    ref         TEXT UNIQUE NOT NULL,    -- e.g. P001
    name        TEXT NOT NULL,
    dob         TEXT NOT NULL,
    ward        TEXT NOT NULL,
    doctor_id   INTEGER NOT NULL REFERENCES users(id),
    medicare_no TEXT NOT NULL,           -- PII: AES-GCM encrypted when L4 is on
    diagnosis   TEXT NOT NULL            -- PHI: AES-GCM encrypted when L4 is on
);
CREATE TABLE lab_results (
    id         INTEGER PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    test       TEXT NOT NULL,
    value      TEXT NOT NULL,
    unit       TEXT NOT NULL,
    taken_on   TEXT NOT NULL
);
CREATE TABLE notes (
    id         INTEGER PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    author_id  INTEGER NOT NULL REFERENCES users(id),
    body       TEXT NOT NULL,
    created    TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

# All people and numbers below are fictional.
USERS = [
    # id, username, password, role, display name, patient_id
    (1, "dr_tran", "tran123", "doctor", "Dr Mai Tran", None),
    (2, "dr_patel", "patel123", "doctor", "Dr Ravi Patel", None),
    (3, "alice", "alice123", "patient", "Alice Walker", 1),
    (4, "bob", "bob123", "patient", "Bob Nguyen", 2),
]
PATIENTS = [
    # id, ref, name, dob, ward, doctor_id, medicare_no, diagnosis
    (1, "P001", "Alice Walker", "1985-03-12", "Cardiology", 1, "2123 45670 1", "Hypertension, stage 1"),
    (2, "P002", "Bob Nguyen", "1979-11-02", "Oncology", 2, "3345 81234 2", "Hodgkin lymphoma, stage II"),
    (3, "P003", "Chloe Martin", "1992-07-25", "Endocrinology", 1, "4456 92345 1", "Type 2 diabetes"),
    (4, "P004", "Dana Lee", "1988-01-30", "Infectious Diseases", 2, "5567 03456 3", "HIV positive, on ART"),
]
LABS = [
    (1, "Blood pressure", "142/91", "mmHg", "2026-11-28"),
    (1, "LDL cholesterol", "3.4", "mmol/L", "2026-11-28"),
    (2, "White cell count", "11.2", "x10^9/L", "2026-12-01"),
    (3, "HbA1c", "7.9", "%", "2026-11-20"),
    (4, "Viral load", "<20", "copies/mL", "2026-11-15"),
]
# Demo TOTP secrets for the doctor accounts. A real portal generates one per user at
# enrolment and shows it once as a QR code; these are fixed so the attack script and
# tools/totp_code.py can produce the same codes as the doctor's phone would.
TOTP_SECRETS = {
    "dr_tran": "OJJGJ5K7KYEQ5QLAKY4MPTKMLDPLJANH",
    "dr_patel": "YXQ3MUE66RQZR5PA5ZHCZBXLS7R5TOWU",
}
NOTES = [
    (1, 1, "Patient reports mild headaches. Review BP medication in 4 weeks."),
    (2, 2, "Cycle 3 of ABVD completed. Tolerating well."),
]


class PIICipher:
    """AES-256-GCM for individual database fields (Layer 4).

    The patient id is passed as associated data, so a ciphertext copied into
    another patient's row fails authentication instead of decrypting.
    """

    PREFIX = "enc:"

    def __init__(self, key: bytes):
        self._aes = AESGCM(key)

    def encrypt(self, plaintext: str, aad: str) -> str:
        nonce = os.urandom(12)  # 96-bit nonce, never reused with the same key
        ct = self._aes.encrypt(nonce, plaintext.encode(), aad.encode())
        return self.PREFIX + base64.b64encode(nonce + ct).decode()

    def decrypt(self, token: str, aad: str) -> str:
        if not token or not token.startswith(self.PREFIX):
            return token  # stored in plaintext (L4 disabled)
        raw = base64.b64decode(token[len(self.PREFIX):])
        return self._aes.decrypt(raw[:12], raw[12:], aad.encode()).decode()


def load_key() -> bytes:
    """Read the 256-bit key from PORTAL_PII_KEY, or create a local demo key.

    In production the key would come from a key vault / KMS and never sit next
    to the database. For a localhost demo a key file is acceptable.
    """
    env = os.environ.get("PORTAL_PII_KEY")
    if env:
        return base64.b64decode(env)
    DATA_DIR.mkdir(exist_ok=True)
    key_file = DATA_DIR / "pii.key"
    if not key_file.exists():
        key_file.write_bytes(base64.b64encode(AESGCM.generate_key(bit_length=256)))
    return base64.b64decode(key_file.read_bytes())


def load_log_key() -> bytes:
    """Key for the L5 log hash chain (HMAC-SHA256), kept apart from the PII key.

    Same caveat as load_key(): in production it would live in a KMS or on the
    log server, so that an attacker on the web host cannot re-sign edited lines.
    """
    env = os.environ.get("PORTAL_LOG_KEY")
    if env:
        return base64.b64decode(env)
    DATA_DIR.mkdir(exist_ok=True)
    key_file = DATA_DIR / "log.key"
    if not key_file.exists():
        key_file.write_bytes(base64.b64encode(os.urandom(32)))
    return base64.b64decode(key_file.read_bytes())


def db_path(port: int) -> Path:
    return DATA_DIR / f"portal_{port}.db"


def init_db(port: int, hash_passwords: bool, cipher: "PIICipher | None") -> Path:
    """Delete and recreate the database for this server."""
    DATA_DIR.mkdir(exist_ok=True)
    path = db_path(port)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    for uid, username, pw, role, display, pid in USERS:
        stored = generate_password_hash(pw) if hash_passwords else pw
        conn.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?)",
                     (uid, username, stored, role, display, pid, TOTP_SECRETS.get(username)))
    for pid, ref, name, dob, ward, doc, medicare, diag in PATIENTS:
        if cipher:
            medicare = cipher.encrypt(medicare, aad=str(pid))
            diag = cipher.encrypt(diag, aad=str(pid))
        conn.execute("INSERT INTO patients VALUES (?,?,?,?,?,?,?,?)",
                     (pid, ref, name, dob, ward, doc, medicare, diag))
    conn.executemany("INSERT INTO lab_results (patient_id, test, value, unit, taken_on) "
                     "VALUES (?,?,?,?,?)", LABS)
    conn.executemany("INSERT INTO notes (patient_id, author_id, body) VALUES (?,?,?)", NOTES)
    conn.commit()
    conn.close()
    return path


def connect(path: Path) -> sqlite3.Connection:
    """Normal read/write connection used by the application."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


# Layer 4: least privilege. SQLite has no database users, so the same idea is
# enforced with a read-only connection plus an authorizer callback that only
# allows reading the patient-directory columns the search feature needs.
SEARCH_ALLOWED_COLUMNS = {("patients", c) for c in ("id", "ref", "name", "dob", "ward", "doctor_id")}


def _search_authorizer(action, arg1, arg2, _db, _source):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        return sqlite3.SQLITE_OK if (arg1, arg2) in SEARCH_ALLOWED_COLUMNS else sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY  # no INSERT/UPDATE/DELETE/ATTACH/PRAGMA, no other tables


def connect_search_readonly(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.set_authorizer(_search_authorizer)
    return conn
