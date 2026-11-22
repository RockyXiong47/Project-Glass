"""Anomaly detection models for network traffic.

Both models learn what normal traffic looks like from benign data only, then
flag anything that doesn't fit:

    predict() returns 1 for normal traffic and -1 for an anomaly.
    score() returns a number per connection: below 0 means anomaly, and the
    lower the number, the more unusual the connection.

Features come from connection_features.extract_features(), which turns parsed Zeek
conn.log records into numbers.
"""

from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from src.Directory import Directory


class AnomalyModel:
    """Shared code for the anomaly detection models.

    Subclasses set model_file_name and build self.model in __init__.
    """

    model_file_name = "model.joblib"

    def __init__(self, model):
        self.model = model

    def _file_path(self):
        return Path(Directory.EXPORT_MODEL.get_dir()) / self.model_file_name

    def is_trained(self):
        """Return True once the model has been trained or loaded."""
        return hasattr(self.model, "n_features_in_")

    def train(self, X, y=None):
        """Learn what normal traffic looks like.

        Args:
            X: Feature matrix of benign traffic, one row per connection.
            y: Not used. These models learn from normal traffic only. It's
                accepted so the models work like other scikit-learn code.

        Returns:
            This model, so calls can be chained.

        Raises:
            ValueError: If X has no rows.
        """
        if len(X) == 0:
            raise ValueError("no training data: X has no rows")
        self.model.fit(X)
        return self

    def predict(self, X):
        """Label each connection: 1 for normal, -1 for anomaly."""
        return self.model.predict(X)

    def score(self, X):
        """Score each connection: below 0 is an anomaly, lower is more unusual."""
        return self.model.decision_function(X)

    def export_model(self):
        """Save the trained model to the project's model folder.

        Returns:
            The path of the saved file.

        Raises:
            ValueError: If the model hasn't been trained yet.
        """
        if not self.is_trained():
            raise ValueError("train the model before exporting it")
        file_path = self._file_path()
        joblib.dump(self.model, file_path)
        return file_path

    def load_model(self):
        """Load a model saved by export_model().

        Only load files this app saved: joblib files can run code when loaded.

        Returns:
            This model, so calls can be chained.

        Raises:
            FileNotFoundError: If no model has been exported yet.
        """
        self.model = joblib.load(self._file_path())
        return self


class O_C_SVM(AnomalyModel):
    """One-Class Support Vector Machine.

    Draws a boundary around normal traffic. Connections that land outside it
    are anomalies. Features are standardized first, because an SVM compares
    distances and would otherwise be dominated by the biggest numbers.
    """

    model_file_name = "oc_svm.joblib"

    def __init__(self, nu=0.05, gamma="scale"):
        """Create an untrained model.

        Args:
            nu: About the share of training traffic allowed to fall outside the
                boundary. 0.05 means roughly 5% of normal traffic gets flagged.
            gamma: How tightly the boundary wraps the data. "scale" picks a
                value from the data.
        """
        super().__init__(
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    ("svm", OneClassSVM(kernel="rbf", nu=nu, gamma=gamma)),
                ]
            )
        )


class Iso_Forest(AnomalyModel):
    """Isolation Forest.

    Builds random trees that split the data. Unusual connections are isolated
    in fewer splits than normal ones. Trains much faster than the SVM on large
    data sets.
    """

    model_file_name = "iso_forest.joblib"

    def __init__(self, n_estimators=100, contamination=0.05, random_state=42):
        """Create an untrained model.

        Args:
            n_estimators: Number of trees.
            contamination: Share of training traffic to treat as unusual. Sets
                the cut-off between normal and anomaly. 0.05 matches the SVM's
                nu, so both flag roughly 5% of normal traffic. ("auto" flagged
                far too much normal traffic in testing.)
            random_state: Seed, so training gives the same result every time.
        """
        super().__init__(
            IsolationForest(
                n_estimators=n_estimators,
                contamination=contamination,
                random_state=random_state,
            )
        )
