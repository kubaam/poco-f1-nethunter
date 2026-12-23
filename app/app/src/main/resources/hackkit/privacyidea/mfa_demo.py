"""Enroll a one-time-code token, use it, then handle a lost phone. Private throwaway database."""
import logging

from privacyidea.app import create_app
from privacyidea.lib.token import check_serial_pass, enable_token, init_token
from privacyidea.lib.tokenclass import TokenClass
from privacyidea.models import db

logging.disable(logging.CRITICAL)


def next_code(token: TokenClass) -> str:
    """The six digits the phone would show now."""
    return str(token.get_otp()[2])


app = create_app(config_name="production", config_file="pi.cfg", silent=True)
with app.app_context():
    db.create_all()
    old = init_token({"type": "hotp", "genkey": 1, "description": "old phone"})
    print("Code from the phone accepted:", check_serial_pass(old.token.serial, next_code(old))[0])
    unused = next_code(old)
    enable_token(old.token.serial, enable=False)
    refused = not check_serial_pass(old.token.serial, unused)[0]
    print("Phone reported lost, old token refused:", refused)
    new = init_token({"type": "hotp", "genkey": 1, "description": "new phone"})
    accepted = check_serial_pass(new.token.serial, next_code(new))[0]
    print("Replacement accepted:", accepted)
    assert refused and accepted
