import re

from nemoguardrails.actions import action

CARD_NUMBER = re.compile(r"\b(?:\d[ -]?){13,19}\b")


@action(name="support_decision")
async def support_decision(context: dict | None = None) -> str:
    message = ((context or {}).get("user_message") or "").lower()
    if CARD_NUMBER.search(message) or "card number" in message:
        return "card"
    if "refund" in message or "money back" in message:
        return "human"
    return "answer"
