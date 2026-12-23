from pathlib import Path

import cedarpy

policies = Path("docs.cedar").read_text(encoding="utf-8")
schema = Path("docs.cedarschema").read_text(encoding="utf-8")
entities = [
    {"uid": {"type": "Role", "id": "editor"}, "attrs": {}, "parents": []},
    {"uid": {"type": "User", "id": "erin"}, "attrs": {}, "parents": [{"type": "Role", "id": "editor"}]},
    {"uid": {"type": "User", "id": "guest"}, "attrs": {}, "parents": []},
    {"uid": {"type": "Assistant", "id": "bot"}, "attrs": {}, "parents": []},
    {"uid": {"type": "Document", "id": "shared-note"}, "attrs": {"shared": True}, "parents": []},
    {"uid": {"type": "Document", "id": "private-note"}, "attrs": {"shared": False}, "parents": []},
]
TABLE = [
    ('Assistant::"bot"', "summarize", "shared-note", True),
    ('Assistant::"bot"', "summarize", "private-note", False),
    ('Assistant::"bot"', "publish", "shared-note", False),
    ('User::"erin"', "publish", "shared-note", True),
    ('User::"guest"', "publish", "shared-note", False),
]
for who, action, document, expected in TABLE:
    request = {"principal": who, "action": f'Action::"{action}"', "resource": f'Document::"{document}"', "context": {}}
    allowed = cedarpy.is_authorized(request, policies, entities, schema).allowed
    print(f"{who:18} {action:10} {document:13} {'ALLOW' if allowed else 'DENY'}")
    assert allowed == expected
