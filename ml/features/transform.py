"""Offline features; no implied live exporter parity."""

from sklearn.impute import SimpleImputer

EXCLUDED = {
    "Label",
    "target",
    "Timestamp",
    "Flow ID",
    "Source IP",
    "Destination IP",
    "SimillarHTTP",
    "Unnamed: 0",
    "Fwd Header Length.1",
}
CONTEXT = {"Protocol", "Inbound", "Source Port", "Destination Port"}


def select_numeric_features(header, feature_set="all"):
    if feature_set not in {"all", "without_context"}:
        raise ValueError("Unknown feature set")
    excluded = EXCLUDED | (CONTEXT if feature_set == "without_context" else set())
    return [name for name in header if name not in excluded]


def make_preprocessor():
    return SimpleImputer(strategy="median", keep_empty_features=True)
