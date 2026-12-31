"""Host checks for the AutoPTS permission and bond evidence, without a simulator."""

from unittest.mock import Mock, call, patch

import pytest

from tools.pyrite import dual


@pytest.mark.parametrize(("status", "value", "expected"), [
    (0x05, b"", None),
    (0x0F, b"", None),
    (0, b"fresh", b"fresh"),
])
def test_read(status: int, value: bytes, expected: bytes | None) -> None:
    """Accept a matching ATT value or an explicit, empty denial for a protected read."""
    with patch.object(dual.btp, "gattc_read"), patch.object(dual.btp, "gattc_read_rsp", return_value=(status, (value,))):
        dual.check_read("02b200000022", 16, expected)


@pytest.mark.parametrize(("status", "value", "expected"), [
    (0, b"", None),
    (0, b"fresh", None),
    (0x05, b"data", None),
    (0x01, b"", None),
    (0, b"stale", b"fresh"),
    (0x05, b"", b"fresh"),
])
def test_bad_read(status: int, value: bytes, expected: bytes | None) -> None:
    """Reject unrelated errors, data on denial and stale values in an ATT response."""
    with patch.object(dual.btp, "gattc_read"), patch.object(dual.btp, "gattc_read_rsp", return_value=(status, (value,))):
        with pytest.raises(RuntimeError, match="handle 16"):
            dual.check_read("02b200000022", 16, expected)


def test_requires_authentication() -> None:
    """An already encrypted link must fail the higher permission specifically on authentication."""
    with patch.object(dual.btp, "gattc_read"), patch.object(dual.btp, "gattc_read_rsp") as response:
        response.return_value = (0x05, (b"",))
        dual.check_read("02b200000022", 19, None, encrypted=True)
        response.return_value = (0x0F, (b"",))
        with pytest.raises(RuntimeError, match="handle 19"):
            dual.check_read("02b200000022", 19, None, encrypted=True)


def test_restore() -> None:
    """A second subscription write or another pairing cannot stand in for a restored bond."""
    events = [
        "known_peer=0", "encrypted bonded=1", "subscription written",
        "known_peer=1", "encrypted bonded=1", "subscription restored",
    ]
    log = "".join(f"[esp] [1.23s] (uart0) SEC: {event}\n" for event in events)
    dual.verify_restoration(log)
    for invalid in (
        log.replace("known_peer=1", "known_peer=0"),
        log.replace("bonded=1", "bonded=0"),
        log.replace("subscription restored", "subscription written"),
        log.replace("subscription restored", "repeat pairing refused"),
        log + "[esp] [2.34s] (uart0) SEC: repeat pairing refused\n",
        "",
    ):
        with pytest.raises(RuntimeError, match="bond events"):
            dual.verify_restoration(invalid)


@pytest.mark.parametrize(("left", "right"), [
    (None, None),
    ("000001", None),
    ("000001", "000002"),
    ("123", "123"),
    ("abc123", "abc123"),
])
def test_no_confirmation(left: str | None, right: str | None) -> None:
    """Do not approve either host on missing, malformed or conflicting ESP and Nordic displays."""
    pair = Mock(spec=dual.Pair)
    pair.select_iut.return_value.gap.get_passkey.side_effect = [left, right]
    with patch.object(dual.btp, "gap_passkey_confirm_response") as confirm:
        with pytest.raises(RuntimeError, match="numeric comparison"):
            dual.confirm_numbers(pair, "peripheral", "central")
        confirm.assert_not_called()


def test_numeric_comparison() -> None:
    """Send confirmations to the correct peer on each worker, including leading zeroes."""
    pair = Mock(spec=dual.Pair)
    esp, nordic = Mock(), Mock()
    pair.select_iut.side_effect = {"esp": esp, "nordic": nordic}.__getitem__
    esp.gap.get_passkey.return_value = nordic.gap.get_passkey.return_value = "000001"
    esp.gap.connections = {"central": Mock(addr_type=dual.Addr.le_random)}
    with patch.object(dual.btp, "gap_passkey_confirm_response") as confirm:
        dual.confirm_numbers(pair, "peripheral", "central")
        assert confirm.call_args_list == [
            call("peripheral", dual.Addr.le_public, "000001"),
            call("central", dual.Addr.le_random, "000001"),
        ]
        assert pair.select_iut.call_args_list == [call("esp"), call("nordic"), call("esp"), call("nordic")]


def test_bond_lifecycle() -> None:
    """Require two restarts, one restore, deletion and a fresh pairing with no old subscription."""
    events = [
        "known_peer=0", "numeric comparison", "encrypted bonded=1", "subscription written",
        "software restart", "known_peer=1", "encrypted bonded=1", "subscription restored",
        "bond deleted", "software restart", "known_peer=0", "numeric comparison", "encrypted bonded=1",
    ]
    log = "".join(f"[esp] [1.23s] (uart0) SEC: {event}\n" for event in events)
    dual.verify_restoration(log, lifecycle=True)
    for invalid in (
        log.replace("software restart", "reset requested", 1),
        log.replace("bond deleted", "deletion requested"),
        log.replace("known_peer=1", "known_peer=0"),
        log.replace("numeric comparison", "other pairing"),
        log.replace("known_peer=1", "known_peer=1\n[esp] [1.23s] (uart0) SEC: numeric comparison"),
        log + "[esp] [2.34s] (uart0) SEC: subscription restored\n",
    ):
        with pytest.raises(RuntimeError, match="bond events"):
            dual.verify_restoration(invalid, lifecycle=True)
