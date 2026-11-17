from pathlib import Path

import numpy as np
from sklearn.svm import OneClassSVM

from src.Directory import Directory


class O_C_SVM:

    def __init__(self):
        self.model = OneClassSVM()
        self.model_file_name = 'oc_svm.pkl'

    def train(self, X, y):
        pass


    def load_model(self):
        file_path = Path(Directory.EXPORT_MODEL.get_dir())
        file_path = file_path / self.model_file_name
        params = np.load(file_path)


    def predict(self, X):
        pass



    def export_model(self):
        parameters = {
            'support_vectors':self.model.support_vectors_,
            'dual_coef_':self.model.dual_coef_,
            'intercept_':self.model.intercept_,
            'support':self.model.support_,
            'n_support':self.model.n_support_,
            'offset':self.model.offset_,
            'gamma':self.model._gamma,
            'kernel':self.model.kernel,
            'nu': self.model.nu,
        }
        file_path = Path(Directory.EXPORT_MODEL.get_dir())

        file_path = file_path / self.model_file_name

        np.savez(file_path, **parameters)

        return file_path


class Iso_Forest:
    pass