"""Shared helper functions for Client and Server."""
import json, hashlib, time, struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROTATE_EVERY = 3 # Change the AES key after every 3 messages

# --- SOCKET HELPERS ---
def send_msg(sock, data: bytes):
    sock.sendall(struct.pack(">I", len(data)) + data)

def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk: raise ConnectionError("Connection closed")
        data += chunk
    return data

def recv_msg(sock) -> bytes:
    length = struct.unpack(">I", recv_exact(sock, 4))[0]
    return recv_exact(sock, length)

# --- KEY DERIVATION ---
def derive_key(secret: bytes, info: bytes) -> bytes:
    """Turns the DH secret into an AES-256 key"""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)

def key_fingerprint(key: bytes) -> str:
    """Shows a short ID for the key so we can see it change"""
    return hashlib.sha256(key).hexdigest()[:12]

# --- MILESTONE 4: TAMPER-PROOF AUDIT LOG ---
class AuditLog:
    def __init__(self, filename):
        self.filename = filename
        self.prev_hash = "0" * 64 # First hash is all zeros
        self.index = 0
        open(filename, "w").close()

    def add(self, event: str, detail: str = ""):
        entry = {
            "index": self.index, 
            "time": time.strftime("%H:%M:%S"),
            "event": event, 
            "detail": detail, 
            "prev_hash": self.prev_hash
        }
        # Hash the entry
        text = json.dumps(entry, sort_keys=True)
        entry["hash"] = hashlib.sha256(text.encode()).hexdigest()
        
        # Save to file
        with open(self.filename, "a") as f:
            f.write(json.dumps(entry) + "\n")
            
        self.prev_hash = entry["hash"]
        self.index += 1
        print(f"[AUDIT LOG {entry['index']}] {event} - {detail}")