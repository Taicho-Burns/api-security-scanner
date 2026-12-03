"""The target guard decides what may be scanned at all."""
import pytest

from scanner.guard import TargetError, check_target_allowed, is_loopback_or_private, parse_target


@pytest.mark.parametrize("url", ["http://localhost:8000", "http://127.0.0.1:8000",
                                 "http://[::1]:8000", "http://192.168.1.10", "http://10.0.0.5:3000"])
def test_local_and_private_targets_allowed(url):
    assert "local" in check_target_allowed(url)


def test_public_host_refused_without_verifier():
    with pytest.raises(TargetError):
        check_target_allowed("https://api.example.com")


def test_public_host_needs_verifier_approval():
    with pytest.raises(TargetError):
        check_target_allowed("https://api.example.com", verifier=lambda host: False)
    assert "verified" in check_target_allowed("https://api.example.com", verifier=lambda host: True)


def test_verifier_receives_hostname_only():
    seen = []
    check_target_allowed("https://api.example.com:8443/v1", verifier=lambda host: seen.append(host) or True)
    assert seen == ["api.example.com"]


@pytest.mark.parametrize("url", ["ftp://example.com", "not-a-url", "http://", "http://127.0.0.1:80x/"])
def test_malformed_targets_rejected(url):
    with pytest.raises(TargetError):
        parse_target(url)


def test_userinfo_trick_uses_real_host():
    # "localhost@" is only a username: the real host is example.com.
    assert parse_target("http://localhost@example.com/")[1] == "example.com"
    assert not is_loopback_or_private("example.com")
