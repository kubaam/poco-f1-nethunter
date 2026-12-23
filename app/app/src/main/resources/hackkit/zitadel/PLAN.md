# Two organizations, one shared app
| Who | Organization | Role | Can manage |
|---|---|---|---|
| Ana | North | ORG_OWNER | North users only |
| Ben | South | ORG_OWNER | South users only |

The shared app belongs to a project in North. North grants the project to South with the role `reader`,
and Ben can hand out only that role. Never give anyone an IAM_* role for daily work: those cover every organization.
