from __future__ import annotations

import argparse
from unittest.mock import AsyncMock, patch

import pytest

from py_uconnect import __main__ as cli

ENV = {"UCONNECT_BRAND": "FIAT_EU", "UCONNECT_EMAIL": "user@example.com"}


def run(argv: list[str], env: dict[str, str], answers: list[str]) -> argparse.Namespace:
    """Runs the command line, returns the arguments the command was run with"""

    command = AsyncMock(return_value=0)
    with (
        patch.dict("os.environ", env, clear=True),
        patch("sys.argv", ["uconnect", *argv]),
        patch("getpass.getpass", side_effect=answers) as getpass,
        patch.object(cli, "_run", command),
        pytest.raises(SystemExit) as exit_,
    ):
        cli.main()

    assert getpass.call_count == len(answers)
    assert exit_.value.code == 0
    args: argparse.Namespace = command.call_args.args[0]
    return args


def test_password_is_asked_for() -> None:
    args = run(["vehicles"], ENV, ["secret"])

    assert args.password == "secret"
    assert args.pin is None


def test_pin_is_asked_for_a_command() -> None:
    args = run(["command", "VIN", "RDL"], ENV, ["secret", "1234"])

    assert (args.password, args.pin) == ("secret", "1234")


def test_nothing_asked_when_given() -> None:
    env = ENV | {"UCONNECT_PASSWORD": "secret", "UCONNECT_PIN": "1234"}

    args = run(["command", "VIN", "RDL"], env, [])

    assert (args.password, args.pin) == ("secret", "1234")


def test_empty_password_is_refused() -> None:
    with (
        patch.dict("os.environ", ENV, clear=True),
        patch("sys.argv", ["uconnect", "vehicles"]),
        patch("getpass.getpass", return_value=""),
        pytest.raises(SystemExit) as exit_,
    ):
        cli.main()

    assert exit_.value.code == 2
