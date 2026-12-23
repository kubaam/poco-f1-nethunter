"""The researcher's code. It runs on the owner's side, only after the owner approved it."""
import json
from pathlib import Path

import syft as sy

ages = [int(line) for line in Path(sy.resolve_dataset_file_path("survey")).read_text().split()]
Path("outputs/result.json").write_text(json.dumps({"people": len(ages), "average": sum(ages) / len(ages)}))
