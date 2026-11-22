import json

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import OneClassSVM

# 1. Load JSON
with open("network_traffic.json") as f:
    network_traffic = json.load(f)

df = pd.DataFrame(network_traffic)

# 2. Validate fields

required_fields = [
    "device_name",
    "source_ip",
    "destination_ip",
    "port",
    "protocol",
    "time_stamp",
]

missing = set(required_fields) - set(df.columns)

if missing:
    raise ValueError(f"Missing fields: {missing}")

# 3. Preprocess

df["time_stamp"] = pd.to_datetime(
    df["time_stamp"],
utc=True,
errors="coerce"
)

df = df.dropna(subset=required_fields)

hour = df["time_stamp"].dt.hour
day = df["time_stamp"].dt.dayofweek

df["hour_sin"] = np.sin(2* np.pi * hour / 24)
df["hour_cos"] = np.cos(2* np.pi * hour / 24)

df["day_sin"] = np.sin(2* np.pi * day / 24)
df["day_cos"] = np.cos(2* np.pi * day / 24)

# 4. Define features
categorical_features = [
    "device_name",
    "source_ip",
    "destination_ip",
    "port",
    "protocol",
]

numeric_features = [
    "hour_sin",
    "hour_cos",
    "day_sin",
    "day_cos",
]

X = df[categorical_features + numeric_features]

# 5. Preprocessing pipeline

preprocessor = ColumnTransformer([
    (
        "categorical",
        OneHotEncoder(
            handle_unknown="ignore",
            min_frequency=5,
            max_categories=100,
            sparse_output=True,
        ),
        (
            "numerical",
            StandardScaler(),
            numeric_features
        )
    )
])

# 6. Train One-Class SVM

model = Pipeline([
    ("preprocessor", preprocessor),
    ("classifier", OneClassSVM(
        kernel="rbf",
        gamma="scale",
        nu=0.05,
    ))
])

model.fit(X)

joblib.dump(model, "network_anomaly_model.pkl")

# 7. Detect anomalies
df["prediction"] = model.predict(X)
df["anomaly_score"] = model.decision_function(X)
df["status"] = np.where(
    df["prediction"] == -1,
    "ANOMALY",
    "NORMAL"
)

# 8. Export JSON
output = []

for _, row in df.iterrows():

    output.append({
        "device_name": row["device_name"],
        "source_ip": row["source_ip"],
        "destination_ip": row["destination_ip"],
        "port": row["port"],
        "protocol": row["protocol"],
        "time_stamp": row["time_stamp"],
        "anomaly_score": float(row["anomaly_score"]),
    })