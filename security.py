import base64
import hashlib
import hmac
import json
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from keys import SigningKey

PASSWORD_ROUNDS = 600_000
MAX_PROOF_BYTES = 8_192
MAX_RELEASE_BYTES = 4 * 1024 * 1024
RSA_SIGNATURE_BYTES = 384

# Public labels bind signatures to their intended purpose.
RETURN_CONTEXT = b"equipment-loan:return:v1\n"
RELEASE_CONTEXT = b"equipment-loan:release:v1\n"


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ROUNDS)


def password_matches(password, salt, expected):
    return hmac.compare_digest(password_hash(password, salt), expected)


def token_hash(token):
    # Session tokens already contain 256 random bits. Store only their digest.
    return hashlib.sha256(token.encode("ascii")).digest()


def read_bounded(path, limit):
    path = Path(path)
    if not path.is_file():
        raise ValueError("Choose a regular input file.")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("The input file is too large.")
    return data


def seal_contact(key, loan_id, contact):
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(key).encrypt(nonce, contact.encode("utf-8"), loan_id.encode("ascii"))
    return nonce + encrypted


def open_contact(key, loan_id, stored):
    # AESGCM verifies the authentication tag before returning the contact.
    plain = AESGCM(key).decrypt(stored[:12], stored[12:], loan_id.encode("ascii"))
    return plain.decode("utf-8")


def generate_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def save_key_pair(directory, name, private_key):
    (directory / f"{name}-private.pem").write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    (directory / f"{name}-public.pem").write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))


def sign(private_path, data):
    with SigningKey(private_path) as pem:
        key = serialization.load_pem_private_key(pem, password=None)
        try:
            return key.sign(
                data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        finally:
            del key  # Release the loaded key before the file contents are cleared.


def verify(public_path, data, signature):
    key = serialization.load_pem_public_key(read_bounded(public_path, 4096))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
        raise ValueError("Expected a 3072-bit RSA public key.")
    if len(signature) != RSA_SIGNATURE_BYTES:
        raise ValueError("Unexpected signature length.")
    key.verify(
        signature, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )


def canonical_json(value):
    # Fixed UTF-8 bytes and field order let another process verify the same record.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def make_proof(private_path, reference, returned_at):
    record = {"version": 1, "reference": reference, "returned_at_utc": returned_at}
    signature = sign(private_path, RETURN_CONTEXT + canonical_json(record))
    return canonical_json({
        "record": record, "signature": base64.b64encode(signature).decode("ascii")
    }) + b"\n"


def verify_proof(data, public_path):
    wrapper = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(wrapper, dict) or set(wrapper) != {"record", "signature"}:
        raise ValueError("Unexpected confirmation structure.")
    record = wrapper["record"]
    if not isinstance(record, dict) or set(record) != {"version", "reference", "returned_at_utc"}:
        raise ValueError("Unexpected confirmation record.")
    if type(record["version"]) is not int or record["version"] != 1:
        raise ValueError("Unsupported confirmation version.")
    if not all(isinstance(record[field], str) for field in ("reference", "returned_at_utc")):
        raise ValueError("Invalid confirmation fields.")
    if not isinstance(wrapper["signature"], str):
        raise ValueError("Invalid confirmation signature.")
    signature = base64.b64decode(wrapper["signature"], validate=True)
    verify(public_path, RETURN_CONTEXT + canonical_json(record), signature)