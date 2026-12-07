"""

It creates the CA, server certificate, client key, and DH parameters.
"""
import os, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, dh

# Create folders to store the keys
os.makedirs("ca", exist_ok=True)
os.makedirs("server", exist_ok=True)
os.makedirs("client", exist_ok=True)
os.makedirs("truststore", exist_ok=True)

def new_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def save_key(key, path):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

def get_name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

now = datetime.datetime.now(datetime.timezone.utc)

print("1. Creating Certificate Authority (CA)...")
ca_key = new_rsa_key()
ca_cert = (x509.CertificateBuilder()
           .subject_name(get_name("Legacy Bank CA")).issuer_name(get_name("Legacy Bank CA"))
           .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
           .sign(ca_key, hashes.SHA256()))
save_key(ca_key, "ca/ca_key.pem")
open("ca/ca_cert.pem", "wb").write(ca_cert.public_bytes(serialization.Encoding.PEM))

print("2. Creating Server Certificate (Signed by CA)...")
server_key = new_rsa_key()
server_cert = (x509.CertificateBuilder()
               .subject_name(get_name("legacybank-server")).issuer_name(ca_cert.subject)
               .public_key(server_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
               .sign(ca_key, hashes.SHA256()))
save_key(server_key, "server/server_key.pem")
open("server/server_cert.pem", "wb").write(server_cert.public_bytes(serialization.Encoding.PEM))

print("3. Creating Client Keys...")
client_key = new_rsa_key()
save_key(client_key, "client/client_key.pem")
open("truststore/client_pub.pem", "wb").write(client_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

print("4. Generating DH Parameters (Please wait a few seconds)...")
params = dh.generate_parameters(generator=2, key_size=2048)
open("dh_params.pem", "wb").write(params.parameter_bytes(serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))

print("Setup Complete! You can now run server.py and client.py")