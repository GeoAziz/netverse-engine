import pytest
from services.trace_validator import validate_and_pin_destination


def test_blocks_metadata_and_loopback():
    with pytest.raises(ValueError, match="blocked"):
        validate_and_pin_destination("169.254.169.254")
    with pytest.raises(ValueError, match="blocked"):
        validate_and_pin_destination("127.0.0.1")


def test_blocks_unauthorized_private_ip():
    with pytest.raises(ValueError, match="outside authorized"):
        validate_and_pin_destination("10.0.0.5", authorized_cidrs=["192.168.1.0/24"])


def test_permits_authorized_private_ip():
    assert validate_and_pin_destination("192.168.1.42", authorized_cidrs=["192.168.1.0/24"]) == "192.168.1.42"


def test_permits_public_ip():
    assert validate_and_pin_destination("1.1.1.1") == "1.1.1.1"
