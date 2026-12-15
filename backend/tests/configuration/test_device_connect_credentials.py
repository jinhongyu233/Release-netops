from __future__ import annotations

import uuid

from api.devices import _resolve_connection_target
from core.crypto import encrypt_credential
from database import get_db_connection


def _seed_dual_device(
    *,
    ip_address: str = "192.0.2.88",
    username: str = "admin",
    normal_username: str = "netadmin",
    normal_password: str = "normal-secret-123",
    admin_username: str = "admin",
    admin_password: str = "admin-secret-456",
    auth_model: str = "dual",
    legacy_password: str = "",
) -> str:
    device_id = f"dev-{uuid.uuid4().hex[:10]}"
    asset_id = f"asset-{uuid.uuid4().hex[:10]}"
    now = "2026-12-10T00:00:00+00:00"
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO physical_assets (
                   id, asset_type, asset_tag, hostname, vendor, platform,
                   management_ip, auth_model,
                   username, password,
                   normal_username, normal_password,
                   admin_username, admin_password,
                   created_at, updated_at
               ) VALUES (?, 'network_device', ?, ?, 'H3C', 'h3c_comware', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                asset_id,
                f"TAG-{device_id}",
                f"host-{device_id}",
                ip_address,
                auth_model,
                username if auth_model == "single" else "",
                encrypt_credential(legacy_password) if legacy_password else "",
                normal_username,
                encrypt_credential(normal_password) if normal_password else "",
                admin_username,
                encrypt_credential(admin_password) if admin_password else "",
                now,
                now,
            ),
        )
        conn.execute(
            """INSERT INTO devices (
                   id, hostname, ip_address, platform, vendor, asset_id,
                   auth_model, username, password,
                   normal_username, normal_password,
                   admin_username, admin_password
               ) VALUES (?, ?, ?, 'h3c_comware', 'H3C', ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                device_id,
                f"host-{device_id}",
                ip_address,
                asset_id,
                auth_model,
                username,
                encrypt_credential(legacy_password) if legacy_password else "",
                normal_username,
                encrypt_credential(normal_password) if normal_password else "",
                admin_username,
                encrypt_credential(admin_password) if admin_password else "",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return device_id


def test_resolve_connection_target_matches_admin_and_normal_roles_in_dual_mode(isolated_db):
    device_id = _seed_dual_device()

    admin_target = _resolve_connection_target({
        "device_id": device_id,
        "username": "admin",
        "password": "",
        "check_mode": "deep",
    })
    assert admin_target["username"] == "admin"
    assert admin_target["password"] == "admin-secret-456"

    normal_target = _resolve_connection_target({
        "device_id": device_id,
        "username": "netadmin",
        "password": "",
        "check_mode": "deep",
    })
    assert normal_target["username"] == "netadmin"
    assert normal_target["password"] == "normal-secret-123"


def test_resolve_connection_target_falls_back_to_paired_default_for_blank_or_unknown_username(isolated_db):
    device_id = _seed_dual_device()

    blank_user_target = _resolve_connection_target({
        "device_id": device_id,
        "username": "",
        "password": "",
        "check_mode": "deep",
    })
    assert blank_user_target["username"] == "netadmin"
    assert blank_user_target["password"] == "normal-secret-123"

    stale_user_target = _resolve_connection_target({
        "device_id": device_id,
        "username": "stale-legacy-user",
        "password": "",
        "check_mode": "deep",
    })
    assert stale_user_target["username"] == "netadmin"
    assert stale_user_target["password"] == "normal-secret-123"


def test_resolve_connection_target_does_not_cross_pair_when_requested_role_has_no_password(isolated_db):
    device_id = _seed_dual_device(normal_password="", admin_password="only-admin-password")

    target = _resolve_connection_target({
        "device_id": device_id,
        "username": "netadmin",
        "password": "",
        "check_mode": "deep",
    })
    assert target["username"] == "admin"
    assert target["password"] == "only-admin-password"


def test_resolve_connection_target_honors_explicit_password_and_single_and_adhoc_modes(isolated_db):
    dual_device_id = _seed_dual_device()
    override_target = _resolve_connection_target({
        "device_id": dual_device_id,
        "username": "temp-ops",
        "password": "temp-override-password",
        "check_mode": "deep",
    })
    assert override_target["username"] == "temp-ops"
    assert override_target["password"] == "temp-override-password"

    single_device_id = _seed_dual_device(
        ip_address="192.0.2.89",
        auth_model="single",
        username="ops",
        legacy_password="single-secret-789",
        normal_username="",
        normal_password="",
        admin_username="",
        admin_password="",
    )
    single_target = _resolve_connection_target({
        "device_id": single_device_id,
        "username": "ops",
        "password": "",
        "check_mode": "deep",
    })
    assert single_target["username"] == "ops"
    assert single_target["password"] == "single-secret-789"

    adhoc_target = _resolve_connection_target({
        "ip_address": "192.0.2.99",
        "username": "adhoc-user",
        "password": "adhoc-password",
        "check_mode": "deep",
    })
    assert adhoc_target["username"] == "adhoc-user"
    assert adhoc_target["password"] == "adhoc-password"
