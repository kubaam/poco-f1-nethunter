"""Only recommend products that exist, always with a reason, otherwise fall back."""
import json
from typing import Any

from guardrails import Guard, OnFailAction
from guardrails.validators import FailResult, PassResult, ValidationResult, Validator, register_validator

CATALOG = {"BAG-01", "LAMP-07", "MUG-12"}
FALLBACK = "Sorry, I have no safe recommendation right now. Please browse the catalog."


@register_validator(name="shop/known-product", data_type="string")
class KnownProduct(Validator):
    def _validate(self, value: Any, metadata: dict[str, Any]) -> ValidationResult:
        try:
            item = json.loads(value)
        except json.JSONDecodeError:
            return FailResult(error_message="not valid JSON")
        if not isinstance(item, dict) or item.get("id") not in CATALOG:
            return FailResult(error_message="product is not in the catalog")
        if not str(item.get("reason") or "").strip():
            return FailResult(error_message="reason is missing")
        return PassResult()


guard = Guard().use(KnownProduct(on_fail=OnFailAction.NOOP))


def recommend(model_output: str) -> str:
    result = guard.validate(model_output)
    if not result.validation_passed:
        return FALLBACK
    item = json.loads(model_output)
    return f"{item['id']}: {item['reason']}"


if __name__ == "__main__":
    good = '{"id": "LAMP-07", "reason": "Warm light for reading"}'
    invented = '{"id": "SOFA-99", "reason": "Very comfy"}'
    no_reason = '{"id": "MUG-12", "reason": ""}'
    for output in (good, invented, no_reason, "buy the lamp!"):
        print(f"AI said: {output}\nShown:   {recommend(output)}\n")
    assert recommend(good).startswith("LAMP-07")
    assert {recommend(x) for x in (invented, no_reason, "buy the lamp!")} == {FALLBACK}
