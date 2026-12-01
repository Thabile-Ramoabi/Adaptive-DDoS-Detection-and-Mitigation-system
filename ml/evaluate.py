"""Binary metrics with undefined rates explicitly represented as null."""

from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, roc_auc_score


def binary_metrics(target, predictions, scores=None):
    tn, fp, fn, tp = confusion_matrix(target, predictions, labels=[0, 1]).ravel()
    result = {
        "accuracy": float(accuracy_score(target, predictions)),
        "attack_recall": float(tp / (tp + fn)) if tp + fn else None,
        "false_positive_rate": float(fp / (tn + fp)) if tn + fp else None,
        "benign_recall": float(tn / (tn + fp)) if tn + fp else None,
        "macro_f1": float(
            f1_score(
                target, predictions, labels=[0, 1], average="macro", zero_division=0
            )
        ),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "support": {"benign": int(tn + fp), "attack": int(tp + fn)},
    }
    result["roc_auc"] = (
        float(roc_auc_score(target, scores))
        if scores is not None and tn + fp and tp + fn
        else None
    )
    return result
