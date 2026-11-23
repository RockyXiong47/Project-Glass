import argparse
from pathlib import Path

from src.object_class.TrafficRepository import TrafficRepository
from src.view.View import View
from src.view.ViewModel import ViewModel
from src.config.Config import Config


def main():

    config = Config()
    config.load()
    traffic_repo = TrafficRepository()
    traffic_repo.load()


    view_model = ViewModel(config, traffic_repo)
    view = View(view_model)
    view_model.start_background_polling()
    view.mainloop()


if __name__ == "__main__":
    main()
