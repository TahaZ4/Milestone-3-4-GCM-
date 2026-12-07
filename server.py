"""Legacy Bank SERVER"""
import socket
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from common import *

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

# Load our keys and the client's trusted public key
server_key = serialization.load_pem_private_key(open("server/server_key.pem", "rb").read(), None)
server_cert_pem = open("server/server_cert.pem", "rb").read()
client_pub = serialization.load_pem_public_key(open("truststore/client_pub.pem", "rb").read())
dh_params = serialization.load_pem_parameters(open("dh_params.pem", "rb").read())

log = AuditLog("server_audit.log")
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 5000))
srv.listen(1)

print("[SERVER] Listening on port 5000...")
conn, addr = srv.accept()
log.add("CONNECTION", f"Connected to {addr[0]}")

# --- STEP 1: SIGNED DIFFIE-HELLMAN HANDSHAKE ---
print("\n[SERVER] Starting Handshake...")
dh_private = dh_params.generate_private_key() # Ephemeral key for PFS
dh_public_bytes = dh_private.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

# Sign the DH public key with our RSA private key to prove it is really us
signature = server_key.sign(dh_public_bytes, PSS, hashes.SHA256())

# Send Certificate + DH Key + Signature to Client
send_msg(conn, server_cert_pem)
send_msg(conn, dh_public_bytes)
send_msg(conn, signature)
print("[SERVER] Sent Certificate, DH key, and Signature.")

# Receive Client's DH key
client_dh_bytes = recv_msg(conn)
client_dh_public = serialization.load_der_public_key(client_dh_bytes)

# Compute shared secret and derive AES key
shared_secret = dh_private.exchange(client_dh_public)
key = derive_key(shared_secret, b"session-key-0")
log.add("HANDSHAKE", "Signed DHE complete. AES key established.")

# --- STEP 2: RECEIVE TRANSACTIONS ---
print("\n[SERVER] Waiting for encrypted transactions...")
seq = 0
rotations = 0

while True:
    data = recv_msg(conn)
    nonce, ciphertext = data[:12], data[12:]
    aad = seq.to_bytes(8, "big") # Prevents replay attacks
    
    # Decrypt with AES-GCM (Will crash if tampered with)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        log.add("REJECTED", "GCM integrity check failed! Data was tampered.")
        break

    # Split the message into the Signature and the actual Data
    sig_len = client_pub.key_size // 8 
    client_sig, payload = plaintext[:sig_len], plaintext[sig_len:]
    
    # Verify the client's signature
    try:
        client_pub.verify(client_sig, payload, PSS, hashes.SHA256())
    except InvalidSignature:
        log.add("REJECTED", "Invalid Client Signature!")
        break

    if payload == b"BYE":
        log.add("DISCONNECT", "Client finished.")
        break
        
    log.add("TRANSACTION", f"Msg {seq}: {payload.decode()} [Signature VALID]")
    seq += 1

    # --- STEP 3: KEY ROTATION ---
    if seq % ROTATE_EVERY == 0:
        rotations += 1
        key = derive_key(key, f"rotate-{rotations}".encode())
        log.add("KEY_ROTATED", f"New key #{rotations}: {key_fingerprint(key)}")

conn.close()
srv.close()