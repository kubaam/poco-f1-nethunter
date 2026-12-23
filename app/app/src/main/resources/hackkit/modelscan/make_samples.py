"""Create three tiny sample files. The flagged one is never loaded."""
import pickle
import sys
from pathlib import Path


class Flagged:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return eval, ("'harmless sample'",)


folder = Path(sys.argv[1])
folder.joinpath("clean.pkl").write_bytes(pickle.dumps({"weights": [0.1, 0.2]}))
folder.joinpath("flagged.pkl").write_bytes(pickle.dumps(Flagged()))
folder.joinpath("notes.xyz").write_text("not a model", encoding="utf-8")
