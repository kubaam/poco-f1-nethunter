"""Mask phone numbers and e-mails in a support ticket, keep issue IDs readable.

Still needs human review: names, street addresses, order numbers and anything
written in an unusual way ("john at example dot com") are NOT detected here.
"""
from presidio_analyzer.predefined_recognizers import EmailRecognizer, PhoneRecognizer
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

RECOGNIZERS = (
    EmailRecognizer(),
    PhoneRecognizer(supported_regions=("US", "GB", "CZ")),
)
OPERATORS = {
    "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<EMAIL>"}),
    "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "<PHONE>"}),
}


def mask_ticket(text: str) -> str:
    found = [hit for r in RECOGNIZERS for hit in r.analyze(text, r.supported_entities, None)]
    return AnonymizerEngine().anonymize(text, found, OPERATORS).text


if __name__ == "__main__":
    ticket = "ISSUE-4821: Alex cannot log in. Mail alex@example.com or call +1 212-555-0143."
    masked = mask_ticket(ticket)
    print("Before:", ticket)
    print("After: ", masked)
    assert "ISSUE-4821" in masked, "the issue ID must survive"
    assert "alex@example.com" not in masked and "555-0143" not in masked
