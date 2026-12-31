"""Home-network mode: certificate, who gets in, account first, cookie over HTTPS, backups (ADR 0025)."""
import subprocess
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app import auth, cli, config, datadir, lan
from app.db import SessionLocal, init_db
from app.main import app
from app.models import User, UserSession

PW = "correct horse battery"


@pytest.fixture
def no_users(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "AUTH_DISABLED", False)
    monkeypatch.setattr(config, "WEB_DIST", tmp_path)
    monkeypatch.setattr(lan, "port_free", lambda port: True)
    init_db()
    with SessionLocal() as db:
        db.execute(delete(UserSession))
        db.execute(delete(User))
        db.commit()


def test_certificate_is_private_and_reused(tmp_path):
    cert, key = lan.ensure_certificate(tmp_path / "tls")
    assert key.stat().st_mode & 0o777 == 0o600 and "PRIVATE KEY" in key.read_text()
    assert len(lan.fingerprint(cert).split(":")) == 32
    before = cert.read_bytes()
    assert lan.ensure_certificate(tmp_path / "tls")[0].read_bytes() == before


def test_certificate_is_renewed_before_expiry(tmp_path, monkeypatch):
    monkeypatch.setattr(lan, "CERT_DAYS", 5)
    old = lan.ensure_certificate(tmp_path)[0].read_bytes()
    monkeypatch.setattr(lan, "CERT_DAYS", 397)
    assert lan.ensure_certificate(tmp_path)[0].read_bytes() != old


@pytest.mark.parametrize("host,ok", [("192.168.1.5", True), ("10.0.0.2", True), ("127.0.0.1", True),
                                     ("fe80::1%eth0", True), ("8.8.8.8", False), ("", False), ("nonsense", False)])
def test_only_local_clients(host, ok):
    with TestClient(lan.LocalClientsOnly(app), client=(host, 5000)) as c:
        assert c.get("/api/v1/health").status_code == (200 if ok else 403)


def test_addresses_skip_tunnel_loopback_and_public():
    assert lan.parse_addresses("192.168.1.20 10.66.3.4 127.0.0.1 8.8.8.8 fe80::1 junk 10.0.0.5") == ["192.168.1.20", "10.0.0.5"]


@pytest.mark.parametrize("out,blocks", [("Local network sharing setting: block\n", True),
                                        ("Local network sharing setting: allow\n", False)])
def test_mullvad_warning(monkeypatch, out, blocks):
    monkeypatch.setattr(lan.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(lan.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ""))
    assert lan.mullvad_blocks_lan() is blocks


def test_account_is_made_before_serving(no_users, monkeypatch):
    served: list[int] = []
    monkeypatch.setattr(lan, "serve", served.append)
    monkeypatch.setattr("builtins.input", lambda prompt="": "admin")
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "short")
    assert cli.main(["serve-lan"]) == 1 and not served
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PW)
    assert cli.main(["serve-lan", "--port", "8001"]) == 0 and served == [8001]
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked again"))
    assert cli.main(["serve-lan"]) == 0


def test_refuses_without_login(no_users, monkeypatch):
    monkeypatch.setattr(config, "AUTH_DISABLED", True)
    monkeypatch.setattr(lan, "serve", lambda port: pytest.fail("served without login"))
    assert cli.main(["serve-lan"]) == 1


def test_https_cookie_is_secure_with_its_own_name(no_users, monkeypatch):
    monkeypatch.setattr(config, "COOKIE_SECURE", True)
    with TestClient(app, base_url="https://192.168.1.20:8000") as c:
        r = c.post("/api/v1/auth/setup", json={"username": "admin", "password": PW})
        assert r.headers["set-cookie"].startswith(auth.SECURE_COOKIE + "=") and "secure" in r.headers["set-cookie"].lower()
        assert c.get("/api/v1/cases").status_code == 200


def test_certificate_never_in_a_backup(tmp_path):
    root = tmp_path / "data"
    lan.ensure_certificate(root / "tls")
    z = datadir.write_backup(tmp_path / "full.zip", include_secrets=True, root=root)
    assert zipfile.ZipFile(z).namelist() == []
