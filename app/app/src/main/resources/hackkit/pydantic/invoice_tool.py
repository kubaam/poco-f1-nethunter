from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class DraftInvoice(BaseModel):
    """Arguments an AI agent may send to the draft invoice tool."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    recipient_id: str = Field(pattern=r"^cus_[a-z0-9]{6}$")
    amount_cents: int = Field(gt=0, le=1_000_000)
    currency: Literal["EUR", "USD", "CZK"]


GOOD = {"recipient_id": "cus_abc123", "amount_cents": 1999, "currency": "EUR"}
BAD = {
    "decimal amount": GOOD | {"amount_cents": 19.99},
    "amount as text": GOOD | {"amount_cents": "1999"},
    "unknown currency": GOOD | {"currency": "XYZ"},
    "missing recipient": {k: v for k, v in GOOD.items() if k != "recipient_id"},
    "extra field": GOOD | {"send_now": True},
}

if __name__ == "__main__":
    print("accepted:", DraftInvoice.model_validate(GOOD))
    for name, args in BAD.items():
        try:
            DraftInvoice.model_validate(args)
        except ValidationError as error:
            print(f"rejected: {name:18} {error.errors()[0]['msg']}")
        else:
            raise AssertionError(f"{name} should have been rejected")
