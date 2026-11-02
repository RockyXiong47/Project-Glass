import numpy as np
from sklearn.svm import OneClassSVM


class OCSVM:
    def __init__(self):
        self.X_train = None

        self.X_test_normal = None
        self.X_test_outliers = None
        self.X_test = None

        self.model = None

    def train(self):
        # 1. Generate synthetic normal data (Training should only be normal data)
        self.X_train = np.random.normal(loc=0.0, scale=1.0, size=(100,2))
        print(self.X_train)

        # 2. Generate a mix of normal and outlier data for testing
        self.X_test_normal = np.random.normal(loc=0.0, scale=1.0, size=(20,2))
        self.X_test_outliers = np.random.normal(loc=0.0, scale=1.0, size=(10,2))
        self.X_test = np.vstack((self.X_test_normal, self.X_test_outliers))

        # 3. Initialize and fit for the OneClassSVM
        # 'nu' acts as an upper bound on training errors (approx. 5% outliers allowed in
        self.model = OneClassSVM(kernel="rbf", gamma=0.1, nu=0.05)
        self.model.fit(self.X_train)

    def predict(self):
        predictions = self.model.predict(self.X_test)
        return predictions

    def score(self):
        raw_scores = self.model.decision_function(self.X_test)
        return raw_scores


if __name__ == '__main__':
    model = OCSVM()
    model.train()
    prediction = model.predict()
    score = model.score()

    print ("Predictions (1=Normal, -1=Anomaly):\n", prediction)
    print ("Score:", score)

