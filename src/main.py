from machine_learning_algorithm.anomaly_scorer import AnomalyScorer
from src.config.Config import Config
from src.object_class.TrafficRepository import TrafficRepository
from src.view.View import View
from src.view.ViewModel import ViewModel


def main():

    # Load application configuration
    config = Config()
    config.load()

    # Load previously saved traffic
    traffic_repo = TrafficRepository()
    traffic_repo.load()

    # Load previously saved anomaly scorer
    scorer = AnomalyScorer()
    scorer.load_from_file()

    # Initialize ViewModel
    view_model = ViewModel(
        config=config,
        traffic_repo=traffic_repo
    )

    # Initialize View
    view = View(view_model)

    try:
        # Start background log monitoring
        view_model.start_background_polling()

        # Start GUI
        view.mainloop()

    finally:
        # Stop threads and save application data
        try:
            view_model.shutdown()

        finally:
            config.export()


if __name__ == "__main__":
    main()
