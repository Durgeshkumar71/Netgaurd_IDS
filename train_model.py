"""
NetGuard IDS — ML Model Training
=================================
Dataset  : NSL-KDD  (KDDTrain+.txt / KDDTest+.txt)
Download : https://www.kaggle.com/datasets/hassan06/nslkdd
Algorithm: Random Forest  (primary)  +  XGBoost  (secondary)
Output   : model/ids_model.pkl   — saved trained model
           model/label_encoder.pkl
           model/scaler.pkl
           model/feature_names.pkl

Run:
    pip install pandas scikit-learn xgboost joblib matplotlib seaborn
    python train_model.py
"""

import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.ensemble         import RandomForestClassifier
from sklearn.preprocessing    import LabelEncoder, StandardScaler
from sklearn.model_selection  import train_test_split, cross_val_score
from sklearn.metrics          import (classification_report,
                                      confusion_matrix,
                                      accuracy_score)
try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    print("[!] XGBoost not installed. Only Random Forest will be trained.")
    print("    Install with: pip install xgboost")


# ──────────────────────────────────────────────
#  1.  COLUMN NAMES  (NSL-KDD has no header row)
# ──────────────────────────────────────────────
COLUMNS = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label",          # attack type  (e.g. "normal", "neptune", "ipsweep" …)
    "difficulty"      # NSL-KDD specific — ignored during training
]

# Map all attack types → 5 broad categories
ATTACK_CATEGORY = {
    "normal"         : "normal",
    # DoS attacks
    "back"           : "dos",   "land"      : "dos",   "neptune"    : "dos",
    "pod"            : "dos",   "smurf"     : "dos",   "teardrop"   : "dos",
    "apache2"        : "dos",   "udpstorm"  : "dos",   "processtable": "dos",
    "mailbomb"       : "dos",
    # Probe attacks
    "ipsweep"        : "probe", "nmap"      : "probe", "portsweep"  : "probe",
    "satan"          : "probe", "mscan"     : "probe", "saint"      : "probe",
    # R2L (Remote to Local)
    "ftp_write"      : "r2l",   "guess_passwd": "r2l", "imap"       : "r2l",
    "multihop"       : "r2l",   "phf"       : "r2l",   "spy"        : "r2l",
    "warezclient"    : "r2l",   "warezmaster": "r2l",  "sendmail"   : "r2l",
    "named"          : "r2l",   "snmpattack": "r2l",   "snmpguess"  : "r2l",
    "worm"           : "r2l",   "xlock"     : "r2l",   "xsnoop"     : "r2l",
    "httptunnel"     : "r2l",
    # U2R (User to Root)
    "buffer_overflow": "u2r",   "loadmodule": "u2r",   "perl"       : "u2r",
    "rootkit"        : "u2r",   "ps"        : "u2r",   "sqlattack"  : "u2r",
    "xterm"          : "u2r",
}


# ──────────────────────────────────────────────
#  2.  LOAD DATA
# ──────────────────────────────────────────────
def load_dataset(train_path: str, test_path: str = None):
    """Load NSL-KDD CSV files and return a combined DataFrame."""

    print(f"\n[*] Loading training data from: {train_path}")
    df_train = pd.read_csv(train_path, header=None, names=COLUMNS)
    df_train["split"] = "train"

    if test_path and os.path.exists(test_path):
        print(f"[*] Loading test data from   : {test_path}")
        df_test = pd.read_csv(test_path, header=None, names=COLUMNS)
        df_test["split"] = "test"
        df = pd.concat([df_train, df_test], ignore_index=True)
    else:
        print("[!] Test file not found — using train/val split only.")
        df = df_train

    print(f"[+] Total rows loaded: {len(df):,}")
    return df


# ──────────────────────────────────────────────
#  3.  PREPROCESSING
# ──────────────────────────────────────────────
def preprocess(df: pd.DataFrame):
    """
    - Map granular attack labels → 5 categories
    - One-hot encode categorical features
    - Label-encode the target
    - Drop irrelevant columns
    """
    print("\n[*] Preprocessing ...")

    # Drop 'difficulty' column (NSL-KDD specific metadata)
    df = df.drop(columns=["difficulty"], errors="ignore")

    # Map labels
    df["label"] = df["label"].str.strip().str.lower()
    df["label"] = df["label"].map(ATTACK_CATEGORY)
    unknown = df["label"].isna().sum()
    if unknown > 0:
        print(f"[!] {unknown} rows have unknown labels — dropping them.")
        df = df.dropna(subset=["label"])

    # Categorical columns → one-hot
    cat_cols = ["protocol_type", "service", "flag"]
    df = pd.get_dummies(df, columns=cat_cols)

    # Encode target
    le = LabelEncoder()
    df["label_enc"] = le.fit_transform(df["label"])
    print(f"[+] Classes: {list(le.classes_)}")

    return df, le


# ──────────────────────────────────────────────
#  4.  FEATURE SELECTION
# ──────────────────────────────────────────────
def get_features(df: pd.DataFrame):
    """Return X (features) and y (target) arrays."""
    drop_cols = ["label", "label_enc", "split"]
    feature_cols = [c for c in df.columns if c not in drop_cols]
    X = df[feature_cols].values.astype(np.float32)
    y = df["label_enc"].values
    return X, y, feature_cols


# ──────────────────────────────────────────────
#  5.  TRAIN MODELS
# ──────────────────────────────────────────────
def train_random_forest(X_train, y_train):
    print("\n[*] Training Random Forest ...")
    rf = RandomForestClassifier(
        n_estimators   = 100,
        max_depth      = 20,
        min_samples_split = 5,
        n_jobs         = -1,       # use all CPU cores
        random_state   = 42,
        verbose        = 0,
    )
    rf.fit(X_train, y_train)
    print("[+] Random Forest training complete.")
    return rf


def train_xgboost(X_train, y_train, num_classes):
    if not XGBOOST_AVAILABLE:
        return None
    print("\n[*] Training XGBoost ...")
    xgb = XGBClassifier(
        n_estimators   = 200,
        max_depth      = 8,
        learning_rate  = 0.1,
        use_label_encoder = False,
        eval_metric    = "mlogloss",
        num_class      = num_classes,
        n_jobs         = -1,
        random_state   = 42,
        verbosity      = 0,
    )
    xgb.fit(X_train, y_train)
    print("[+] XGBoost training complete.")
    return xgb


# ──────────────────────────────────────────────
#  6.  EVALUATE
# ──────────────────────────────────────────────
def evaluate(model, X_test, y_test, label_encoder, model_name="Model"):
    print(f"\n{'='*50}")
    print(f"  {model_name} — Evaluation")
    print(f"{'='*50}")

    y_pred = model.predict(X_test)
    acc    = accuracy_score(y_test, y_pred)

    print(f"Accuracy : {acc*100:.2f}%\n")
    print(classification_report(
        y_test, y_pred,
        target_names=label_encoder.classes_
    ))

    # Confusion matrix plot
    cm = confusion_matrix(y_test, y_pred)
    plt.figure(figsize=(7, 5))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=label_encoder.classes_,
                yticklabels=label_encoder.classes_)
    plt.title(f"{model_name} — Confusion Matrix")
    plt.ylabel("Actual")
    plt.xlabel("Predicted")
    plt.tight_layout()
    cm_path = f"model/{model_name.lower().replace(' ','_')}_confusion.png"
    plt.savefig(cm_path, dpi=120)
    plt.close()
    print(f"[+] Confusion matrix saved → {cm_path}")

    return acc


# ──────────────────────────────────────────────
#  7.  FEATURE IMPORTANCE PLOT
# ──────────────────────────────────────────────
def plot_feature_importance(model, feature_names, top_n=20):
    importances = model.feature_importances_
    indices     = np.argsort(importances)[::-1][:top_n]
    top_feats   = [feature_names[i] for i in indices]
    top_vals    = importances[indices]

    plt.figure(figsize=(10, 6))
    plt.barh(top_feats[::-1], top_vals[::-1], color="#4C86C6")
    plt.xlabel("Importance score")
    plt.title(f"Top {top_n} features — Random Forest")
    plt.tight_layout()
    plt.savefig("model/feature_importance.png", dpi=120)
    plt.close()
    print("[+] Feature importance plot saved → model/feature_importance.png")


# ──────────────────────────────────────────────
#  8.  SAVE ARTIFACTS
# ──────────────────────────────────────────────
def save_artifacts(rf_model, scaler, label_encoder, feature_names,
                   xgb_model=None):
    os.makedirs("model", exist_ok=True)
    joblib.dump(rf_model,       "model/ids_model.pkl")
    joblib.dump(scaler,         "model/scaler.pkl")
    joblib.dump(label_encoder,  "model/label_encoder.pkl")
    joblib.dump(feature_names,  "model/feature_names.pkl")
    if xgb_model:
        joblib.dump(xgb_model,  "model/ids_xgb_model.pkl")
    print("\n[+] All artifacts saved in  model/")
    print("    ids_model.pkl      ← Random Forest (primary detector)")
    if xgb_model:
        print("    ids_xgb_model.pkl  ← XGBoost (secondary)")
    print("    scaler.pkl         ← feature scaler")
    print("    label_encoder.pkl  ← class labels")
    print("    feature_names.pkl  ← column names for inference")


# ──────────────────────────────────────────────
#  9.  QUICK INFERENCE DEMO
# ──────────────────────────────────────────────
def demo_predict(model, scaler, label_encoder, feature_names):
    """
    Show how the saved model will be used during live detection.
    Pass a dict of raw features → get attack category.
    """
    print("\n[*] Demo: predicting a sample (simulated SYN flood) ...")

    # Build a zero-vector and fill in suspicious values
    sample = {name: 0.0 for name in feature_names}
    sample["duration"]           = 0
    sample["src_bytes"]          = 0
    sample["dst_bytes"]          = 0
    sample["count"]              = 511      # very high connection count
    sample["serror_rate"]        = 1.0      # all SYN errors
    sample["srv_serror_rate"]    = 1.0
    sample["same_srv_rate"]      = 1.0
    # Mark the right one-hot columns if present
    if "protocol_type_tcp" in sample: sample["protocol_type_tcp"] = 1.0
    if "flag_S0" in sample:           sample["flag_S0"] = 1.0

    X_sample = np.array([list(sample.values())], dtype=np.float32)
    X_sample = scaler.transform(X_sample)

    pred_enc  = model.predict(X_sample)[0]
    pred_prob = model.predict_proba(X_sample)[0]
    pred_label= label_encoder.inverse_transform([pred_enc])[0]
    confidence= pred_prob[pred_enc] * 100

    print(f"    Prediction : {pred_label.upper()}")
    print(f"    Confidence : {confidence:.1f}%")
    print("    This flow will trigger a SUSPICIOUS ACTIVITY alert.\n")


# ──────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────
if __name__ == "__main__":

    # ── Paths ── update these to wherever you saved the Kaggle files
    TRAIN_PATH = "data/KDDTrain+.txt"
    TEST_PATH  = "data/KDDTest+.txt"

    # ── Check files exist
    if not os.path.exists(TRAIN_PATH):
        print(f"\n[ERROR] Training file not found: {TRAIN_PATH}")
        print("Steps:")
        print("  1. Go to https://www.kaggle.com/datasets/hassan06/nslkdd")
        print("  2. Download KDDTrain+.txt and KDDTest+.txt")
        print("  3. Place them in the 'data/' folder")
        raise SystemExit(1)

    # ── Load
    df = load_dataset(TRAIN_PATH, TEST_PATH)

    # ── Preprocess
    df, label_encoder = preprocess(df)

    # ── Split train / test
    X, y, feature_names = get_features(df)

    # Use NSL-KDD's own split if available, else 80/20
    if "split" in df.columns:
        train_mask = df["split"].values == "train"
        X_train, y_train = X[train_mask],  y[train_mask]
        X_test,  y_test  = X[~train_mask], y[~train_mask]
        print(f"\n[+] Using dataset split → train: {len(X_train):,}  test: {len(X_test):,}")
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y)
        print(f"\n[+] 80/20 split → train: {len(X_train):,}  test: {len(X_test):,}")

    # ── Scale features
    scaler  = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test  = scaler.transform(X_test)

    # ── Train
    rf_model  = train_random_forest(X_train, y_train)
    xgb_model = train_xgboost(X_train, y_train,
                               num_classes=len(label_encoder.classes_))

    # ── Evaluate
    os.makedirs("model", exist_ok=True)
    rf_acc = evaluate(rf_model, X_test, y_test, label_encoder,
                      "Random Forest")
    if xgb_model:
        evaluate(xgb_model, X_test, y_test, label_encoder, "XGBoost")

    # ── Feature importance
    plot_feature_importance(rf_model, feature_names)

    # ── Save everything
    save_artifacts(rf_model, scaler, label_encoder, feature_names, xgb_model)

    # ── Demo prediction
    demo_predict(rf_model, scaler, label_encoder, feature_names)

    print("=" * 50)
    print("  NetGuard IDS — training complete!")
    print("  Next step: run capture/sniffer.py for live detection")
    print("=" * 50)
