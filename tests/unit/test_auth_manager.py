"""AuthManager's public contract, without transport imports or real-time waits."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
import re
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from mcp_terminal.config import Settings
from mcp_terminal.exceptions import AuthLockoutError, AuthRequiredError
from mcp_terminal.security import auth as auth_module
from mcp_terminal.security.auth import AuthManager


class FakeClock:
    def __init__(self):
        self.seconds = 1000.0
        self.epoch = datetime(2030, 1, 1, tzinfo=UTC)

    def monotonic(self):
        return self.seconds

    def now(self):
        return self.epoch + timedelta(seconds=self.seconds - 1000.0)

    def advance(self, seconds):
        self.seconds += seconds


@pytest.fixture
def clock(monkeypatch):
    clock = FakeClock()

    class LocalDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            value = clock.now()
            return value if tz is None else value.astimezone(tz)

    # Replace only auth's bindings, not time/datetime used by pytest or auditing.
    monkeypatch.setattr(auth_module, "time", SimpleNamespace(monotonic=clock.monotonic))
    monkeypatch.setattr(auth_module, "datetime", LocalDatetime)
    return clock


@pytest.fixture
def compare_spy(monkeypatch):
    spy = Mock(wraps=hmac.compare_digest)
    # Keep the independent reference HMAC calculation and other modules untouched.
    monkeypatch.setattr(auth_module, "hmac", SimpleNamespace(new=hmac.new, compare_digest=spy))
    return spy


def proof_for(settings, challenge, method, *, valid=True):
    if method == "key":
        return settings.auth_key if valid else settings.auth_key + "-incorrect"
    expected = hmac.new(
        settings.auth_key.encode("utf-8"), challenge.nonce.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return expected if valid else ("1" if expected[0] == "0" else "0") + expected[1:]


def verify(manager, settings, challenge, method, *, valid=True, client_id="default"):
    verifier = manager.verify_key if method == "key" else manager.verify_hmac
    return verifier(challenge.challenge_id, proof_for(settings, challenge, method, valid=valid), client_id)


def events_named(audit_events, name):
    return [event for event in audit_events() if event["event"] == name]


def test_challenge_creation_has_unique_ids_32_byte_nonce_and_120_second_expiry(settings, audit, audit_events, clock):
    manager = AuthManager(settings, audit, login_base_url="http://127.0.0.1:8765")
    first = manager.create_challenge()
    second = manager.create_challenge()

    assert first.challenge_id and first.challenge_id != second.challenge_id
    assert re.fullmatch(r"[0-9a-f]{64}", first.nonce)
    assert len(bytes.fromhex(first.nonce)) == 32
    assert first.nonce != second.nonce
    assert datetime.fromisoformat(first.expires_at) == clock.now() + timedelta(seconds=120)
    assert first.login_url == f"http://127.0.0.1:8765/auth/login?challenge_id={first.challenge_id}"
    assert first.instructions
    assert len(events_named(audit_events, "auth.challenge")) == 2
    assert not manager.is_authenticated()


@pytest.mark.parametrize("method", ["key", "hmac"])
@pytest.mark.parametrize("age, accepted", [(119.999, True), (120, False), (121, False)])
def test_challenge_expiry_boundary(settings, audit, audit_events, clock, compare_spy, method, age, accepted):
    manager = AuthManager(settings, audit)
    challenge = manager.create_challenge()
    clock.advance(age)
    success, token, _ = verify(manager, settings, challenge, method)

    assert success is accepted
    assert (token is not None) is accepted
    assert compare_spy.call_count == int(accepted)
    assert len(events_named(audit_events, "auth.success")) == int(accepted)
    assert len(events_named(audit_events, "auth.failed")) == int(not accepted)


@pytest.mark.parametrize("method", ["key", "hmac"])
@pytest.mark.parametrize("valid", [True, False])
def test_key_and_hmac_use_constant_time_comparison(settings, audit, clock, compare_spy, method, valid):
    manager = AuthManager(settings, audit)
    challenge = manager.create_challenge()
    success, token, message = verify(manager, settings, challenge, method, valid=valid)

    expected = proof_for(settings, challenge, method).encode("utf-8")
    supplied = proof_for(settings, challenge, method, valid=valid).encode("utf-8")
    compare_spy.assert_called_once_with(supplied, expected)
    assert success is valid
    assert (token is not None) is valid
    if valid:
        assert message == "Authenticated"
        assert len(token) == 43


@pytest.mark.parametrize("first_method", ["key", "hmac"])
@pytest.mark.parametrize("second_method", ["key", "hmac"])
@pytest.mark.parametrize("first_valid", [True, False])
def test_challenge_consumed_on_success_or_failure_across_both_methods(
    settings, audit, audit_events, clock, compare_spy, first_method, second_method, first_valid
):
    # A higher threshold proves failed attempts consume the nonce independently of lockout.
    settings = replace(settings, auth_max_failures=5)
    manager = AuthManager(settings, audit)
    challenge = manager.create_challenge()
    first = verify(manager, settings, challenge, first_method, valid=first_valid)
    assert first[0] is first_valid
    compare_spy.reset_mock()

    second = verify(manager, settings, challenge, second_method)
    assert second[0] is False
    assert second[1] is None
    assert not manager.status().locked
    compare_spy.assert_not_called()
    assert len(events_named(audit_events, "auth.success")) == int(first_valid)
    assert len(events_named(audit_events, "auth.failed")) == 1 + int(not first_valid)


@pytest.mark.parametrize("method", ["key", "hmac"])
def test_grant_ttl_expires_at_exact_deadline_and_audits_once(settings, audit, audit_events, clock, method):
    settings = replace(settings, auth_ttl_sec=10)
    manager = AuthManager(settings, audit)
    success, token, _ = verify(manager, settings, manager.create_challenge("owner"), method, client_id="owner")
    assert success and token
    initial = manager.status("owner")
    assert initial.remaining_sec == 10
    assert datetime.fromisoformat(initial.expires_at) == clock.now() + timedelta(seconds=10)
    assert manager.is_authenticated("owner")
    assert manager.is_authenticated("unrelated", token)
    clock.advance(9.999)
    assert manager.status("owner").remaining_sec == 1
    assert manager.is_authenticated("unrelated", token)
    assert events_named(audit_events, "auth.expired") == []

    clock.advance(0.001)
    expired = manager.status("owner")
    assert not expired.authenticated
    assert expired.expires_at is None
    assert expired.remaining_sec == 0
    assert not manager.is_authenticated("unrelated", token)
    assert not manager.is_authenticated("owner")
    assert len(events_named(audit_events, "auth.expired")) == 1
    with pytest.raises(AuthRequiredError):
        manager.require_authenticated("owner")
    assert len(events_named(audit_events, "auth.expired")) == 1


@pytest.mark.parametrize("method", ["key", "hmac"])
def test_default_failure_locks_exactly_60_seconds_without_comparing_valid_proof(
    settings, audit, audit_events, clock, compare_spy, method
):
    # Construct with the real dataclass defaults, not constants replacing them.
    defaults = Settings(
        allowed_roots=settings.allowed_roots, default_shell=settings.default_shell,
        auth_key=settings.auth_key, audit_log_path=settings.audit_log_path,
    )
    assert defaults.auth_required is True
    assert defaults.auth_max_failures == 1
    assert defaults.auth_lockout_sec == 60
    manager = AuthManager(defaults, audit)
    failed = manager.create_challenge()
    pending = manager.create_challenge("another-client")
    assert verify(manager, defaults, failed, method, valid=False) == (False, None, "Locked out. Retry after 60s")
    assert manager.status().locked
    assert manager.status().retry_after_sec == 60
    lockouts = events_named(audit_events, "auth.lockout")
    assert any(event["outcome"] == "locked" and event["retry_after_sec"] == 60 for event in lockouts)
    assert len(events_named(audit_events, "auth.failed")) == 1
    compare_spy.reset_mock()

    # Lockout is global to the credential and must precede either proof comparison.
    for locked_method in ("key", "hmac"):
        assert verify(manager, defaults, pending, locked_method, client_id="another-client") == (
            False, None, "Locked out. Retry after 60s"
        )
    with pytest.raises(AuthLockoutError) as exc:
        manager.create_challenge("new-client")
    assert exc.value.retry_after_sec == 60
    with pytest.raises(AuthRequiredError) as exc:
        manager.require_authenticated()
    assert exc.value.locked and exc.value.retry_after_sec == 60
    clock.advance(59.999)
    assert manager.status().locked
    assert manager.status().retry_after_sec == 1
    assert not verify(manager, defaults, pending, method, client_id="another-client")[0]
    compare_spy.assert_not_called()
    assert len(events_named(audit_events, "auth.failed")) == 1

    clock.advance(0.001)
    assert not manager.status().locked
    assert manager.status().retry_after_sec == 0
    # Attempts made while locked must not consume the still-valid challenge.
    success, token, _ = verify(manager, defaults, pending, method, client_id="another-client")
    assert success and token
    assert compare_spy.call_count == 1


def test_configurable_failure_threshold_lockout_and_successful_recovery(settings, audit, audit_events, clock):
    settings = replace(settings, auth_max_failures=3, auth_lockout_sec=7)
    manager = AuthManager(settings, audit)
    for _ in range(2):
        assert verify(manager, settings, manager.create_challenge(), "key", valid=False) == (
            False, None, "Invalid credentials"
        )
        assert not manager.status().locked
    assert verify(manager, settings, manager.create_challenge(), "hmac")[0]
    # Success resets two accumulated failures: a full three new failures are needed.
    for attempt in range(3):
        result = verify(manager, settings, manager.create_challenge(), "hmac", valid=False)
        assert not result[0] and result[1] is None
        assert manager.status().locked is (attempt == 2)
    assert manager.status().retry_after_sec == 7
    clock.advance(6)
    assert manager.status().retry_after_sec == 1
    clock.advance(1)
    assert not manager.status().locked
    assert verify(manager, settings, manager.create_challenge(), "key")[0]
    assert not verify(manager, settings, manager.create_challenge(), "key", valid=False)[0]
    assert not manager.status().locked
    assert len(events_named(audit_events, "auth.failed")) == 6


@pytest.mark.parametrize("bearer_logout", [False, True])
def test_revoke_removes_grant_but_never_shortens_lockout(settings, audit, audit_events, clock, bearer_logout):
    settings = replace(settings, auth_lockout_sec=60, auth_max_failures=1)
    manager = AuthManager(settings, audit)
    success, token, _ = verify(manager, settings, manager.create_challenge(), "key")
    assert success and token
    assert not verify(manager, settings, manager.create_challenge(), "key", valid=False)[0]
    clock.advance(10)
    assert manager.status().retry_after_sec == 50
    manager.revoke(bearer_token=token) if bearer_logout else manager.revoke()
    assert not manager.is_authenticated()
    assert not manager.is_authenticated(bearer_token=token)
    assert manager.status().retry_after_sec == 50
    manager.revoke()
    assert manager.status().retry_after_sec == 50
    clock.advance(49.999)
    assert manager.status().locked
    clock.advance(0.001)
    assert not manager.status().locked
    assert events_named(audit_events, "auth.logout")


def test_revoke_before_threshold_does_not_reset_failures(settings, audit, clock):
    settings = replace(settings, auth_max_failures=2, auth_lockout_sec=9)
    manager = AuthManager(settings, audit)
    assert not verify(manager, settings, manager.create_challenge(), "key", valid=False)[0]
    manager.revoke()
    assert not verify(manager, settings, manager.create_challenge(), "key", valid=False)[0]
    assert manager.status().locked
    assert manager.status().retry_after_sec == 9


def test_explicit_empty_bearer_never_falls_back_to_default_grant(settings, audit, clock):
    manager = AuthManager(settings, audit)
    success, token, _ = verify(manager, settings, manager.create_challenge(), "key")
    assert success and token
    assert manager.is_authenticated()
    assert manager.is_authenticated(bearer_token=token)
    assert not manager.status(token="").authenticated
    assert not manager.is_authenticated(bearer_token="")
    with pytest.raises(AuthRequiredError):
        manager.require_authenticated(bearer_token="")
    manager.revoke(bearer_token="")
    assert manager.is_authenticated()
    assert manager.is_authenticated(bearer_token=token)
