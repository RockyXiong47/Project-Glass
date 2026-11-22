from enum import Enum
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

#Directory enum will hold the directory paths that is going to be used to store and read logs
class Directory(Enum):

    BASE_DIRECTORY = BASE_DIR
    CONFIG = BASE_DIR / 'export_config'
    EXPORT_MODEL = BASE_DIR / "model"
    EXPORT_LOG = BASE_DIR / "export_log"
    EXPORT_DEVICE_NAME = BASE_DIR / "device_name"
    EXPORT_ALERTS = BASE_DIR / "alerts"
    EXPORT_CONFIG = BASE_DIR / "export_config"


    def _create_directory(self):
        Path(self.value).mkdir(parents=True, exist_ok=True)

    # this makes sure that you get a working directory, and it will create a directory for you
    def get_dir(self):
        self._create_directory()
        return self.value





if __name__ == "__main__":
    directory = Directory.EXPORT_MODEL.value
    print(Directory.EXPORT_MODEL.value)
    print(Directory.BASE_DIRECTORY.value)