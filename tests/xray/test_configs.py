"""Validate generated Xray configs against real xray binary (`xray run -test`)."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


FIXTURE_CONFIGS_DIR = Path(__file__).parents[1] / "fixtures" / "configs"
GOLDEN_CONFIGS = sorted(FIXTURE_CONFIGS_DIR.rglob("config.json"))


def _config_id(path: Path) -> str:
    return str(path.relative_to(FIXTURE_CONFIGS_DIR).parent)


def _write_dummy_cert(directory: Path) -> tuple[str, str]:
    """Generate self-signed PEM cert/key pair for configs referencing external cert files."""

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.hexrift")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "dummy-fullchain.pem"
    key_path = directory / "dummy-privkey.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def _prepare_config(src: Path, tmp_path: Path) -> Path:
    """Copy config to tmp_path, substituting missing external TLS cert paths with dummy PEMs."""

    data = json.loads(src.read_text(encoding="utf-8"))
    dummy_pair: tuple[str, str] | None = None
    for inbound in data.get("inbounds", []):
        tls = inbound.get("streamSettings", {}).get("tlsSettings", {})
        for cert in tls.get("certificates", []):
            cert_file = cert.get("certificateFile")
            key_file = cert.get("keyFile")
            if cert_file and key_file and not (Path(cert_file).exists() and Path(key_file).exists()):
                if dummy_pair is None:
                    dummy_pair = _write_dummy_cert(tmp_path)
                cert["certificateFile"], cert["keyFile"] = dummy_pair

    dest = tmp_path / "config.json"
    dest.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return dest


def _run_xray_test(xray_bin: Path, config_path: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("XRAY_LOCATION_ASSET", str(xray_bin.parent))
    return subprocess.run(  # noqa: S603
        [str(xray_bin), "run", "-test", "-c", str(config_path)],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


@pytest.fixture(scope="module")
def xray_bin() -> Path:
    explicit = os.environ.get("XRAY_BIN")
    if explicit:
        path = Path(explicit).resolve()
        assert path.is_file(), f"XRAY_BIN points to missing file: {path}"
        return path
    found = shutil.which("xray")
    if found is None:
        pytest.fail("xray binary not found; set XRAY_BIN or install xray on PATH")
    return Path(found)


@pytest.mark.xray
@pytest.mark.parametrize("config_path", GOLDEN_CONFIGS, ids=_config_id)
def test_golden_config_passes_xray_test(xray_bin: Path, config_path: Path, tmp_path: Path):
    prepared = _prepare_config(config_path, tmp_path)
    result = _run_xray_test(xray_bin, prepared)
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"xray run -test failed for {_config_id(config_path)}:\n{output}"
    assert "Configuration OK." in output


@pytest.mark.xray
def test_native_min_version_rejects_older_xray(xray_bin: Path, tmp_path: Path):
    data = json.loads((FIXTURE_CONFIGS_DIR / "nlA00" / "config.json").read_text(encoding="utf-8"))
    data["version"] = {"min": "99.0.0"}
    dest = tmp_path / "config.json"
    dest.write_text(json.dumps(data, indent=2), encoding="utf-8")

    result = _run_xray_test(xray_bin, dest)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "99.0.0" in output
