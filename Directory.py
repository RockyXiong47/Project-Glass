import os
from enum import Enum
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

#Directory enum will hold the directory paths that is going to be used to store and read logs
class Directory(Enum):

    EXPORT_MODEL = BASE_DIR / "export_model"
    EXPORT_LOG = BASE_DIR / "export_log"

    def get_directory(self):
        return BASE_DIR + self.name

if __name__ == "__main__":
    directory = Directory.EXPORT_MODEL.value
    print(Directory.EXPORT_MODEL.value)