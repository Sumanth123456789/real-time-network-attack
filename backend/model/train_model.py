"""
train_model.py — Train a Random Forest classifier on the NSL-KDD dataset.

STEPS:
  1. Download NSL-KDD dataset (or place files manually)
  2. Preprocess: encode categoricals, scale features
  3. Feature selection with feature importance
  4. Train Random Forest
  5. Evaluate model
  6. Save model, scaler, and label encoder to ../model/

USAGE:
  python model/train_model.py

NSL-KDD Download:
  https://www.unb.ca/cic/datasets/nsl.html
  Files needed: KDDTrain+.txt  and  KDDTest+.txt
  Place them in: model/data/
"""

import os
import pickle
import warnings
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

warnings.filterwarnings("ignore")

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
DATA_DIR   = os.path.join(BASE_DIR, "data")
MODEL_DIR  = BASE_DIR   # Save model files in model/ folder

TRAIN_FILE = os.path.join(DATA_DIR, "KDDTrain+.txt")
TEST_FILE  = os.path.join(DATA_DIR, "KDDTest+.txt")

MODEL_PATH   = os.path.join(MODEL_DIR, "rf_model.pkl")
SCALER_PATH  = os.path.join(MODEL_DIR, "scaler.pkl")
ENCODER_PATH = os.path.join(MODEL_DIR, "label_encoder.pkl")

# ─── NSL-KDD Column Names ─────────────────────────────────────────────────────
COLUMNS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files","num_outbound_cmds",
    "is_host_login","is_guest_login","count","srv_count","serror_rate",
    "srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate",
    "diff_srv_rate","srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","label","difficulty_level",
]

# ─── Step 1: Load data ────────────────────────────────────────────────────────

def load_data():
    """Load NSL-KDD train/test files. Falls back to synthetic demo data."""
    if os.path.exists(TRAIN_FILE):
        print(f"[+] Loading training data from {TRAIN_FILE}")
        train = pd.read_csv(TRAIN_FILE, header=None, names=COLUMNS)
        test  = pd.read_csv(TEST_FILE,  header=None, names=COLUMNS) if os.path.exists(TEST_FILE) else None
        print(f"    Train: {len(train):,} rows  |  Test: {len(test):,} rows" if test is not None else f"    Train: {len(train):,} rows  |  No test file found")
        return train, test
    else:
        print("[!] NSL-KDD dataset not found. Generating synthetic demo data...")
        return _generate_synthetic_data()


def _generate_synthetic_data():
    """
    Create a small synthetic dataset that mimics NSL-KDD structure.
    Useful for testing the pipeline without the real dataset.
    """
    np.random.seed(42)
    n = 5000
    labels = np.random.choice(
        ["normal", "neptune", "ipsweep", "ftp_write", "buffer_overflow"],
        size=n, p=[0.50, 0.25, 0.12, 0.08, 0.05]
    )
    data = {col: np.random.rand(n) * 10 for col in COLUMNS if col not in ("protocol_type","service","flag","label","difficulty_level")}
    data["protocol_type"]    = np.random.choice(["tcp","udp","icmp"], n)
    data["service"]          = np.random.choice(["http","ftp","ssh","other"], n)
    data["flag"]             = np.random.choice(["SF","S0","REJ","RSTO"], n)
    data["label"]            = labels
    data["difficulty_level"] = np.random.randint(1, 21, n)
    df = pd.DataFrame(data)
    train, test = train_test_split(df, test_size=0.2, random_state=42)
    return train.reset_index(drop=True), test.reset_index(drop=True)


# ─── Step 2: Map labels to 5-class categories ─────────────────────────────────

ATTACK_MAP = {
    # Normal
    "normal": "normal",
    # DoS / DDoS
    "back":"dos","land":"dos","neptune":"dos","pod":"dos","smurf":"dos",
    "teardrop":"dos","apache2":"dos","udpstorm":"dos","processtable":"dos","worm":"dos","mailbomb":"dos",
    # Probe
    "ipsweep":"probe","nmap":"probe","portsweep":"probe","satan":"probe","mscan":"probe","saint":"probe",
    # R2L
    "ftp_write":"r2l","guess_passwd":"r2l","imap":"r2l","multihop":"r2l","phf":"r2l",
    "spy":"r2l","warezclient":"r2l","warezmaster":"r2l","sendmail":"r2l","named":"r2l",
    "snmpgetattack":"r2l","snmpguess":"r2l","xlock":"r2l","xsnoop":"r2l","httptunnel":"r2l",
    "rusersd":"r2l","rexd":"r2l","ps":"r2l",
    # U2R
    "buffer_overflow":"u2r","loadmodule":"u2r","perl":"u2r","rootkit":"u2r",
    "sqlattack":"u2r","xterm":"u2r","ps":"u2r",
}

def map_labels(series: pd.Series) -> pd.Series:
    return series.str.strip().str.rstrip(".").map(
        lambda x: ATTACK_MAP.get(x.lower(), "unknown")
    )


# ─── Step 3: Preprocessing ────────────────────────────────────────────────────

def preprocess(df: pd.DataFrame, le_proto=None, le_service=None, le_flag=None):
    """Encode categorical columns, drop irrelevant columns."""
    df = df.copy()

    # Encode protocol_type, service, flag
    for col, le_obj in [("protocol_type", le_proto), ("service", le_service), ("flag", le_flag)]:
        le = le_obj or LabelEncoder()
        if le_obj is None:
            df[col] = le.fit_transform(df[col].astype(str))
        else:
            df[col] = le.transform(df[col].astype(str).map(
                lambda x: x if x in le.classes_ else le.classes_[0]
            ))

    # Drop non-feature columns
    drop_cols = ["label", "difficulty_level"]
    feature_cols = [c for c in COLUMNS if c not in drop_cols]
    X = df[feature_cols].select_dtypes(include=[np.number]).fillna(0)
    return X


# ─── Step 4: Main training pipeline ──────────────────────────────────────────

def train():
    os.makedirs(DATA_DIR,  exist_ok=True)
    os.makedirs(MODEL_DIR, exist_ok=True)

    # ── 1. Load
    train_df, test_df = load_data()

    # ── 2. Map labels
    train_df["category"] = map_labels(train_df["label"])
    if test_df is not None:
        test_df["category"] = map_labels(test_df["label"])

    print("\n[+] Training label distribution:")
    print(train_df["category"].value_counts())

    # ── 3. Encode categoricals (fit on train, transform on test)
    le_proto   = LabelEncoder().fit(train_df["protocol_type"].astype(str))
    le_service = LabelEncoder().fit(train_df["service"].astype(str))
    le_flag    = LabelEncoder().fit(train_df["flag"].astype(str))

    train_df["protocol_type"] = le_proto.transform(train_df["protocol_type"].astype(str))
    train_df["service"]       = le_service.transform(train_df["service"].astype(str))
    train_df["flag"]          = le_flag.transform(train_df["flag"].astype(str))

    # ── 4. Build feature matrix
    drop_cols   = ["label", "difficulty_level", "category"]
    feature_cols = [c for c in train_df.columns if c not in drop_cols and train_df[c].dtype != object]
    X_train = train_df[feature_cols].fillna(0).values
    y_train = train_df["category"].values

    if test_df is not None:
        test_df["protocol_type"] = test_df["protocol_type"].astype(str).map(
            lambda x: x if x in le_proto.classes_ else le_proto.classes_[0]
        )
        test_df["protocol_type"] = le_proto.transform(test_df["protocol_type"])
        test_df["service"] = test_df["service"].astype(str).map(
            lambda x: x if x in le_service.classes_ else le_service.classes_[0]
        )
        test_df["service"] = le_service.transform(test_df["service"])
        test_df["flag"] = test_df["flag"].astype(str).map(
            lambda x: x if x in le_flag.classes_ else le_flag.classes_[0]
        )
        test_df["flag"] = le_flag.transform(test_df["flag"])
        X_test = test_df[feature_cols].fillna(0).values
        y_test = test_df["category"].values
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X_train, y_train, test_size=0.2, random_state=42, stratify=y_train
        )

    print(f"\n[+] Feature matrix: {X_train.shape[0]} train | {X_test.shape[0]} test | {X_train.shape[1]} features")

    # ── 5. Scale
    scaler  = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test  = scaler.transform(X_test)

    # ── 6. Label encoder for model output
    le_label = LabelEncoder()
    y_train  = le_label.fit_transform(y_train)
    y_test   = le_label.transform([c if c in le_label.classes_ else "unknown" for c in y_test])

    print(f"\n[+] Classes: {list(le_label.classes_)}")

    # ── 7. Train Random Forest
    print("\n[+] Training Random Forest (n_estimators=150) ...")
    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=None,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    # ── 8. Evaluate
    y_pred = model.predict(X_test)
    acc    = accuracy_score(y_test, y_pred)
    print(f"\n[+] Test Accuracy: {acc:.4f} ({acc*100:.2f}%)")
    print("\n[+] Classification Report:")
    print(classification_report(y_test, y_pred, target_names=le_label.classes_))

    # ── 9. Feature importance (top 10)
    importances = model.feature_importances_
    indices     = np.argsort(importances)[::-1][:10]
    print("\n[+] Top 10 Feature Importances:")
    for i, idx in enumerate(indices):
        print(f"  {i+1:2d}. {feature_cols[idx]:40s} {importances[idx]:.4f}")

    # ── 10. Save
    with open(MODEL_PATH,   "wb") as f: pickle.dump(model,    f)
    with open(SCALER_PATH,  "wb") as f: pickle.dump(scaler,   f)
    with open(ENCODER_PATH, "wb") as f: pickle.dump(le_label, f)

    print(f"\n[OK] Model   saved -> {MODEL_PATH}")
    print(f"[OK] Scaler  saved -> {SCALER_PATH}")
    print(f"[OK] Encoder saved -> {ENCODER_PATH}")
    print("\n[DONE] Training complete! You can now start the backend with: python app.py")

    return model, scaler, le_label


if __name__ == "__main__":
    train()
