"""Check an SPDX file. Policy: a corrected file is accepted only when this prints ACCEPTED,
and the supplier says what they changed."""
import sys

from spdx_tools.spdx.parser.error import SPDXParsingError
from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document


def problems(path: str) -> list[str]:
    try:
        document = parse_file(path)
    except SPDXParsingError as error:
        return list(error.get_messages())
    return [message.validation_message for message in validate_full_spdx_document(document)]


if __name__ == "__main__":
    found = problems(sys.argv[1])
    for line in found:
        print("-", line)
    print("REJECTED" if found else "ACCEPTED", sys.argv[1].rsplit("/", 1)[-1])
    raise SystemExit(bool(found))
