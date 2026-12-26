import argparse
import ipaddress
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from flask import Flask, g, render_template

from app import create_app, slot_label
from db import SCHEMA, connect
from security import (
    MAX_PROOF_BYTES, MAX_RELEASE_BYTES, RELEASE_CONTEXT, generate_rsa, password_hash,
    read_bounded, save_key_pair, sign, verify, verify_proof,
)

PROJECT = Path(__file__).resolve().parent
INSTANCE_SETTING = "EQUIPMENT_LOAN_INSTANCE"
DEFAULT_INSTANCE = Path.home() / "EquipmentLoanData" / "instance"
CERTIFICATE_DAYS = 30


def instance_path():
    # Keep live keys and data away from the source folder, which may be synced or shared.
    path = Path(os.environ.get(INSTANCE_SETTING, DEFAULT_INSTANCE))
    if not path.is_absolute():
        raise ValueError(f"{INSTANCE_SETTING} must be a full path.")
    path = path.resolve()
    if path.is_relative_to(PROJECT):
        raise ValueError(f"{INSTANCE_SETTING} must be outside the project folder.")
    return path


def make_tls_files(private):
    key = generate_rsa()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Equipment Loan Local Demo")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=CERTIFICATE_DAYS))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        ]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    # Write both new files in full before replacing either of the current ones.
    new_certificate, new_key = private / "tls-cert.new", private / "tls-key.new"
    new_certificate.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    new_key.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    os.replace(new_certificate, private / "tls-cert.pem")
    os.replace(new_key, private / "tls-key.pem")
    return certificate.fingerprint(hashes.SHA256()).hex(":")


def renew_certificate(instance):
    # Replace only the HTTPS files. Contacts and signatures depend on the other keys.
    private = instance / "private"
    if not (private / "tls-key.pem").is_file():
        raise ValueError("Run init before renewing the certificate.")
    return make_tls_files(private)


def init_instance(instance):
    # Refuse to overwrite a previous database or rotate its keys.
    instance.mkdir(parents=True)
    private = instance / "private"
    private.mkdir()
    (private / "cookie.key").write_bytes(secrets.token_bytes(32))
    (private / "contact.key").write_bytes(secrets.token_bytes(32))
    save_key_pair(private, "return", generate_rsa())
    save_key_pair(private, "release", generate_rsa())
    fingerprint = make_tls_files(private)

    with connect(instance / "loans.sqlite3") as connection:
        connection.executescript(SCHEMA)
        credentials = []

        for alias, role, must_change in [
            ("student-a", "student", 0), ("student-b", "student", 0),
            ("lab-tech", "technician", 1),
        ]:
            password = secrets.token_urlsafe(20)
            salt = secrets.token_bytes(16)
            connection.execute(
                """INSERT INTO users (alias, role, salt, password_hash, must_change)
                   VALUES (?, ?, ?, ?, ?)""",
                (alias, role, salt, password_hash(password, salt), must_change),
            )
            credentials.append((alias, password))
        connection.executemany(
            "INSERT INTO equipment (label, location) VALUES (?, ?)",
            [("Mirrorless camera", "Media lab"), ("Field audio recorder", "Media lab"),
             ("USB microscope", "Electronics lab")],
        )
    return credentials, fingerprint


def create_baseline_preview():
    preview = Flask(__name__)
    preview.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]
    preview.jinja_env.globals.update(
        slot_label=slot_label, csrf_token=lambda: "preview-only"
    )
    # Generate the links used by the shared template without registering handlers for them.
    preview.add_url_rule("/logout", endpoint="logout", build_only=True)
    preview.add_url_rule("/loans/<loan_id>", endpoint="loan_detail", build_only=True)

    @preview.get("/", endpoint="dashboard", defaults={"second_state": "approved"})
    @preview.get("/expected-secured", defaults={"second_state": "pending"})
    def queue(second_state):
        g.user = {"alias": "lab-tech", "role": "technician"}
        camera = {"label": "Mirrorless camera", "slot": 1_893_456_000}
        loans = [
            {**camera, "id": "1" * 32, "state": "approved"},
            {**camera, "id": "2" * 32, "state": second_state},
        ]
        return render_template("dashboard.html", loans=loans)

    return preview


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("Choose a port from 1 to 65535.")
    return port


def zip_file(value):
    path = Path(value)
    if path.suffix.lower() != ".zip":
        raise argparse.ArgumentTypeError("Choose a .zip release file.")
    return path


def main():
    parser = argparse.ArgumentParser(description="Manage the equipment loan demo.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("renew-cert", help="Replace only the HTTPS certificate and its key.")
    secure_server = commands.add_parser("serve", help="Start the secured HTTPS application.")
    secure_server.add_argument("--port", type=port_number, default=5447)
    baseline_server = commands.add_parser("serve-baseline", help="Start the read-only baseline preview.")
    baseline_server.add_argument("--port", type=port_number, default=5448)
    receipt = commands.add_parser("verify-return")
    receipt.add_argument("confirmation", type=Path)
    receipt.add_argument("--public-key", type=Path, required=True)
    release = commands.add_parser("sign-release")
    release.add_argument("archive", type=zip_file)
    check = commands.add_parser("verify-release")
    check.add_argument("archive", type=zip_file)
    check.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()

    try:
        instance = instance_path()
        private = instance / "private"
        if args.command == "init":
            credentials, fingerprint = init_instance(instance)
            for alias, password in credentials:
                print(f"{alias}: {password}")
            print("Local TLS certificate SHA-256 fingerprint:", fingerprint)
        elif args.command == "renew-cert":
            fingerprint = renew_certificate(instance)
            print(f"New certificate valid for {CERTIFICATE_DAYS} days. Restart the app to use it.")
            print("Local TLS certificate SHA-256 fingerprint:", fingerprint)
        elif args.command == "serve":
            create_app(instance).run(
                host="127.0.0.1", port=args.port, debug=False, use_reloader=False,
                ssl_context=(str(private / "tls-cert.pem"), str(private / "tls-key.pem")),
            )
        elif args.command == "serve-baseline":
            print(f"Open the baseline preview at http://localhost:{args.port}/", flush=True)
            create_baseline_preview().run(
                host="127.0.0.1", port=args.port, debug=False, use_reloader=False,
            )
        elif args.command == "verify-return":
            verify_proof(read_bounded(args.confirmation, MAX_PROOF_BYTES), args.public_key)
            print("Return signature valid.")
        elif args.command == "sign-release":
            data = read_bounded(args.archive, MAX_RELEASE_BYTES)
            signature = sign(private / "release-private.pem", RELEASE_CONTEXT + data)
            with args.archive.with_suffix(".zip.sig").open("xb") as output:
                output.write(signature)
            print("Release signature written.")
        elif args.command == "verify-release":
            data = read_bounded(args.archive, MAX_RELEASE_BYTES)
            signature = read_bounded(args.archive.with_suffix(".zip.sig"), 384)
            verify(args.public_key, RELEASE_CONTEXT + data, signature)
            print("Release signature valid.")
    except (OSError, ValueError, InvalidSignature, RecursionError) as error:
        message = "Signature invalid." if isinstance(error, InvalidSignature) else str(error)
        parser.exit(1, f"{message}\n")


if __name__ == "__main__":
    main()
