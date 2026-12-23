from marshmallow import Schema, fields


class PublicProfile(Schema):
    id = fields.Integer()
    display_name = fields.String()


class InternalProfile(PublicProfile):
    email = fields.Email()
    billing_iban = fields.String()


USER = {"id": 7, "display_name": "Robin Example", "email": "robin@example.com", "billing_iban": "PLACEHOLDER-IBAN"}

if __name__ == "__main__":
    public, internal = PublicProfile().dumps(USER), InternalProfile().dumps(USER)
    print("Internal:", internal)
    print("Public:  ", public)
    assert "billing" not in public and "IBAN" not in public and "robin@" not in public
    print("Test passed: billing details never reach the public output.")
