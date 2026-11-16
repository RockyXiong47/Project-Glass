import json
from pathlib import Path


class JsonExporter:

    @staticmethod
    def export(data, filename: str) -> None:
        path = Path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as output:
            json.dump(data, output, indent=4)