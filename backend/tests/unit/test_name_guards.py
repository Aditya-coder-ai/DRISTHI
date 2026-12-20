"""Unit & DB tests for 128-char honeytoken rotation and RL bait name guards."""

from backend.app.models.asset import DeceptiveAsset
from backend.app.schemas.honeytoken import HoneytokenGenerateRequest
from backend.app.services.honeytoken_service import HoneytokenService
from backend.app.services.rl_service import _bounded_bait_name
from backend.tests.conftest import ensure_tenant


def test_build_rotated_name_bounds_and_idempotency():
    suffix = " (Rotated)"
    # 128-char base name
    base_128 = "A" * 128
    rot1 = HoneytokenService.build_rotated_name(base_128)
    assert len(rot1) <= 128
    assert rot1.endswith(suffix)
    assert rot1.count(suffix) == 1

    # Already-suffixed and double rotation stay bounded with single suffix
    rot2 = HoneytokenService.build_rotated_name(rot1)
    assert len(rot2) <= 128
    assert rot2.endswith(suffix)
    assert rot2.count(suffix) == 1

    stacked = "Legacy Bait (Rotated) (Rotated)"
    rot_stacked = HoneytokenService.build_rotated_name(stacked)
    assert rot_stacked == "Legacy Bait (Rotated)"

    # Multi-byte Unicode characters are never split mid-character
    unicode_base = "蜜罐トークン" * 30
    rot_uni = HoneytokenService.build_rotated_name(unicode_base)
    assert len(rot_uni) <= 128
    assert rot_uni.endswith(suffix)
    rot_uni.encode("utf-8")

    # Empty / whitespace-only falls back safely
    assert HoneytokenService.build_rotated_name("   ") == "Token (Rotated)"


def test_rotate_honeytoken_db_double_rotation_with_128_char_name(test_db):
    tenant_id = "tenant-rot-guard"
    ensure_tenant(test_db, tenant_id, name="Rotation Guard Tenant")
    test_db.add(
        DeceptiveAsset(
            asset_id="ssh-rot-01",
            tenant_id=tenant_id,
            name="SSH Rotation Asset",
            asset_type="ssh_honeypot",
            status="active",
        )
    )
    test_db.commit()

    svc = HoneytokenService(test_db, tenant_id)
    tok, _raw = svc.generate_honeytoken(
        HoneytokenGenerateRequest(
            asset_id="ssh-rot-01",
            token_type="api_token",
            name="K" * 128,
        )
    )
    _old1, new1, _c1 = svc.rotate_honeytoken(tok.token_id)
    assert len(new1.name) <= 128
    assert new1.name.endswith(" (Rotated)")
    assert new1.name.count(" (Rotated)") == 1

    _old2, new2, _c2 = svc.rotate_honeytoken(new1.token_id)
    assert len(new2.name) <= 128
    assert new2.name.endswith(" (Rotated)")
    assert new2.name.count(" (Rotated)") == 1


def test_bounded_bait_name_handles_long_assets_unicode_and_blank():
    src = "a" * 64
    dst = "b" * 64
    name = _bounded_bait_name("RL Bait", f"{src}->{dst}", "(abc123)")
    assert 1 <= len(name) <= 128
    assert name.startswith("RL Bait ")
    assert name.endswith("(abc123)")

    uni = _bounded_bait_name("RL Lure", "🔐設定ファイル" * 25, "(xyz789)")
    assert 1 <= len(uni) <= 128
    uni.encode("utf-8")

    blank = _bounded_bait_name("   ", "   ", "")
    assert blank and blank.strip() == blank
    assert len(blank) <= 128
