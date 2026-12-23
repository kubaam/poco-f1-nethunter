"""Extract action items. Runs offline: fake_model stands in for a real chat API.

To go live, replace the last line of setup with your provider, for example
    client = instructor.from_provider("openai/<your model>")
"""
import instructor
from openai.types.chat import ChatCompletion
from pydantic import BaseModel, Field


class Action(BaseModel):
    task: str = Field(min_length=3)
    owner: str | None = Field(default=None, description="Leave empty when nobody is named")
    due: str | None = Field(default=None, description="Leave empty when no date is given")

    @property
    def needs_review(self) -> bool:
        return self.owner is None or self.due is None


class Meeting(BaseModel):
    actions: list[Action]


ANSWERS = iter([
    '{"actions": "none"}',  # malformed on purpose: triggers one retry
    '{"actions": [{"task": "Send the draft", "owner": "Kim", "due": "Friday"}, {"task": "Book a room"}]}',
])


def fake_model(**_: object) -> ChatCompletion:
    message = {"role": "assistant", "content": next(ANSWERS)}
    return ChatCompletion.model_validate({
        "id": "demo", "object": "chat.completion", "created": 0, "model": "fake",
        "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    })


create = instructor.patch(create=fake_model, mode=instructor.Mode.JSON)

if __name__ == "__main__":
    notes = "Kim sends the draft on Friday. Someone should book a room."
    meeting = create(
        model="fake", response_model=Meeting, max_retries=2,
        messages=[{"role": "user", "content": f"Extract the actions: {notes}"}],
    )
    print("Notes:", notes)
    for item in meeting.actions:
        print(f"- {item.task} | owner={item.owner} | due={item.due} | {'HUMAN REVIEW' if item.needs_review else 'ok'}")
    assert [a.needs_review for a in meeting.actions] == [False, True]
