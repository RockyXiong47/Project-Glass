import pandas as pd
import numpy as np
import json
import joblib

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import OneClassSVM
from sklearn.pipeline import Pipeline

from src.parser_exporter.json_parser import JsonParser

class O_C_SVM:
    def __init__(self):

        network_data = JsonParser.parse()

        df = pd.DataFrame(network_data)

    def train(self, X, y):
        pass


class Iso_Forest:
    pass