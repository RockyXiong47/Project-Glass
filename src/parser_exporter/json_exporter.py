import json
import os
from pathlib import Path


class JsonExporter:

    @staticmethod
    def export(data: dict | list, filename: str) -> None:
        path = Path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)

        temp_path = path.with_name(path.name + ".tmp")
        with open(temp_path, "w", encoding="utf-8") as output:
            json.dump(data, output, indent=4, ensure_ascii=False)
        os.replace(temp_path, path)  # os.rename fails on Windows if the file exists