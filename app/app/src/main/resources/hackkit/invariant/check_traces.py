from pathlib import Path

from invariant.analyzer import LocalPolicy

policy = LocalPolicy.from_string(Path("calendar.policy").read_text(encoding="utf-8"))


def trace(tool: str, arguments: dict[str, object]) -> list[dict[str, object]]:
    return [
        {"role": "user", "content": "Plan my Tuesday."},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "1", "type": "function", "function": {"name": tool, "arguments": arguments}}]},
    ]


CASES = [
    ("Read the schedule", trace("read_schedule", {"day": "Tuesday"}), True),
    ("Invite without asking", trace("send_invitation", {"to": "sam@example.com", "confirmed_by_user": False}), False),
    ("Invite after a yes", trace("send_invitation", {"to": "sam@example.com", "confirmed_by_user": True}), True),
]
for title, events, allowed in CASES:
    errors = policy.analyze(events).errors
    print(f"{title:24} -> {'BLOCKED' if errors else 'allowed'}")
    assert (not errors) == allowed, title
