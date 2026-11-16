import json
from pathlib import Path



class JsonParser:
    @staticmethod
    def parse(file_name:str | Path):
        try:
            with open(file_name, "r") as json_file:
                data = json.load(json_file)
                return data
        except FileNotFoundError:
            print("Error: the file was not  found.")