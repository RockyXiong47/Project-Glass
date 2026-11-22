import json
from pathlib import Path
from typing import Any


class JsonParser:

    @staticmethod
    def parse(file_name:str | Path) -> Any:
        path = Path(file_name)

        try:
            with open(file_name, "r") as json_file:
                return json.load(json_file)

        except FileNotFoundError:
            print("Error: the file was not  found.")
            return None

        except json.decoder.JSONDecodeError as error:
            print(f"Error: Invalid JSON in {path}: {error}")
            return None