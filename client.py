"""Legacy Bank CLIENT"""
import socket, os
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from common import *

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

# Load our private key and the CA certificate
ca_cert = x509.load_pem_x509_certificate(open("ca/ca_cert.pem", "rb").read())
client_key = serialization.load_pem_private_key(open("client/client_key.pem", "rb").read(), None)

sock = socket.socket()
sock.connect(("127.0.0.1", 5000))
print("[CLIENT] Connected to Server.")

# --- STEP 1: VERIFY SERVER IDENTITY (STOPS MITM) ---
print("\n[CLIENT] Verifying Server Identity...")
cert_pem = recv_msg(sock)
server_dh_bytes = recv_msg(sock)
server_sig = recv_msg(sock)

server_cert = x509.load_pem_x509_certificate(cert_pem)
try:
    # 1. Check if the Server's Certificate was signed by our trusted CA
    ca_cert.public_key().verify(server_cert.signature, server_cert.tbs_certificate_bytes,
                                padding.PKCS1v15(), server_cert.signature_hash_algorithm)
    # 2. Check if the Server signed the DH key with the matching Private Key
    server_cert.public_key().verify(server_sig, server_dh_bytes, PSS, hashes.SHA256())
except InvalidSignature:
    print("!!! WARNING: SERVER NOT AUTHENTIC. MITM ATTACK DETECTED !!!")
    sock.close()
    raise SystemExit(1)
print("[CLIENT] Server verified! Certificate and Signature are valid.")

# --- STEP 2: FINISH DIFFIE-HELLMAN ---
server_dh_public = serialization.load_der_public_key(server_dh_bytes)
my_dh_private = server_dh_public.parameters().generate_private_key() # Ephemeral key
send_msg(sock, my_dh_private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

key = derive_key(my_dh_private.exchange(server_dh_public), b"session-key-0")
print(f"[CLIENT] AES Key #0 created. Fingerprint: {key_fingerprint(key)}")

# --- STEP 3: SEND TRANSACTIONS ---
print("\n[CLIENT] Sending transactions...")
transactions = [
    b"Transfer 100 EGP from ACC-1001 to ACC-2002",
    b"Transfer 250 EGP from ACC-1001 to ACC-3003",
    b"Transfer 75 EGP from ACC-1001 to ACC-4004",
    b"Transfer 500 EGP from ACC-1001 to ACC-5005",
    b"Transfer 20 EGP from ACC-1001 to ACC-6006",
    b"Transfer 900 EGP from ACC-1001 to ACC-7007",
    b"BYE"
]

seq, rotations = 0, 0
for payload in transactions:
    # Sign the transaction with RSA
    signature = client_key.sign(payload, PSS, hashes.SHA256()) 
    
    # Encrypt with AES-GCM
    nonce = os.urandom(12)
    aad = seq.to_bytes(8, "big")
    ciphertext = AESGCM(key).encrypt(nonce, signature + payload, aad)
    
    send_msg(sock, nonce + ciphertext)
    print(f" -> Sent: {payload.decode()}")
    seq += 1

    # Key Rotation
    if seq % ROTATE_EVERY == 0:
        rotations += 1
        key = derive_key(key, f"rotate-{rotations}".encode())
        print(f"[CLIENT] Key rotated. New Fingerprint: {key_fingerprint(key)}")

sock.close()