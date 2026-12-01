"""Temporal LSTM model for per-bin DDoS detection.

Binary classifier: ATTACK (1) vs BENIGN (0).
Input:  (N, sequence_length, n_features) — sequences of 50 ms bins.
Output: scalar probability in [0, 1] per sequence.

Implementation: pure-numpy LSTM (no torch/tensorflow dependency) so the
project stays within its declared dependency set (numpy + scikit-learn).
The LSTM cell follows the standard gate equations with Xavier weight init.
Training uses mini-batch SGD with Adam, binary cross-entropy loss, and
early stopping on validation ROC-AUC.

Data pipeline:
  1. Load bins.jsonl + sequences.jsonl + label-export/labels.jsonl for
     every session in the requested split.
  2. Build input tensor X of shape (N, SEQ, 30); replace None → 0.
  3. Fit StandardScaler on train features (per feature, across all
     time steps in all training sequences), apply to val/test.
  4. Train LSTM, save weights + scaler to artifact directory.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SEQUENCE_LENGTH = 40          # bins per sequence (from config)
N_FEATURES = 30               # feature vector width
HIDDEN_SIZE = 64              # LSTM hidden units
EPOCHS = 50
BATCH_SIZE = 128
LEARNING_RATE = 1e-3
BETAS = (0.9, 0.999)
EPS = 1e-8
PATIENCE = 7                  # early-stopping patience (epochs w/o AUC gain)
COLLECTION = "lstm-lab-collection-v1"

# ---------------------------------------------------------------------------
# LSTM cell (pure numpy, batch-first)
# ---------------------------------------------------------------------------

class LSTMCell:
    """Single LSTM layer operating on a full sequence batch."""

    def __init__(self, input_size: int, hidden_size: int, seed: int = 42):
        rng = np.random.default_rng(seed)
        # Xavier uniform initialisation
        limit_ih = math.sqrt(6.0 / (input_size + hidden_size))
        limit_hh = math.sqrt(6.0 / (hidden_size + hidden_size))

        def wu(r, c, lim):
            return rng.uniform(-lim, lim, (r, c)).astype(np.float32)

        # Input-hidden weights for all 4 gates [i, f, g, o]
        self.W_ih = wu(4 * hidden_size, input_size, limit_ih)   # (4H, I)
        self.W_hh = wu(4 * hidden_size, hidden_size, limit_hh)  # (4H, H)
        self.b_ih = np.zeros(4 * hidden_size, dtype=np.float32)
        self.b_hh = np.zeros(4 * hidden_size, dtype=np.float32)
        # Forget gate bias set to 1 (common practice to prevent vanishing grad)
        f_start = hidden_size
        f_end = 2 * hidden_size
        self.b_ih[f_start:f_end] = 1.0

        self.hidden_size = hidden_size
        self.input_size = input_size

    # -- parameter list (for Adam state init) --------------------------------
    def parameters(self) -> list[np.ndarray]:
        return [self.W_ih, self.W_hh, self.b_ih, self.b_hh]

    # -- forward pass --------------------------------------------------------
    def forward(
        self,
        x: np.ndarray,          # (batch, seq, input_size)
        return_sequence: bool = False,
    ) -> tuple[np.ndarray, tuple]:
        """
        Returns:
            if return_sequence: (batch, seq, hidden)
            else:               (batch, hidden)  — last step output
        """
        batch, seq, _ = x.shape
        H = self.hidden_size
        h = np.zeros((batch, H), dtype=np.float32)
        c = np.zeros((batch, H), dtype=np.float32)
        self._cache: list = []          # stored for backward pass
        hs = []

        for t in range(seq):
            x_t = x[:, t, :]           # (batch, I)
            gates = (x_t @ self.W_ih.T + self.b_ih +
                     h @ self.W_hh.T + self.b_hh)   # (batch, 4H)
            i = _sigmoid(gates[:, :H])
            f = _sigmoid(gates[:, H:2*H])
            g = np.tanh(gates[:, 2*H:3*H])
            o = _sigmoid(gates[:, 3*H:])
            c = f * c + i * g
            h = o * np.tanh(c)
            self._cache.append((x_t, h.copy(), c.copy(), i, f, g, o))
            hs.append(h)

        self._last_x = x
        if return_sequence:
            return np.stack(hs, axis=1), (h, c)
        return h, (h, c)

    # -- backward pass -------------------------------------------------------
    def backward(self, d_out: np.ndarray) -> tuple[np.ndarray, list[np.ndarray]]:
        """
        d_out: (batch, hidden) — gradient from output layer w.r.t. last h.
        Returns (d_x_all, param_grads) where d_x_all is (batch, seq, input_size).
        """
        batch, seq, _ = self._last_x.shape
        H = self.hidden_size
        d_W_ih = np.zeros_like(self.W_ih)
        d_W_hh = np.zeros_like(self.W_hh)
        d_b_ih = np.zeros_like(self.b_ih)
        d_b_hh = np.zeros_like(self.b_hh)
        d_h_next = d_out
        d_c_next = np.zeros((batch, H), dtype=np.float32)
        d_xs = []

        for t in reversed(range(seq)):
            x_t, h_t, c_t, i, f, g, o = self._cache[t]
            # h from previous step
            if t > 0:
                _, h_prev, _, _, _, _, _ = self._cache[t - 1]
            else:
                h_prev = np.zeros((batch, H), dtype=np.float32)
            # c from previous step
            if t > 0:
                _, _, c_prev, _, _, _, _ = self._cache[t - 1]
            else:
                c_prev = np.zeros((batch, H), dtype=np.float32)

            tanh_c = np.tanh(c_t)
            d_o = d_h_next * tanh_c * _sigmoid_deriv(o)
            d_c = d_h_next * o * (1.0 - tanh_c ** 2) + d_c_next
            d_f = d_c * c_prev * _sigmoid_deriv(f)
            d_i = d_c * g * _sigmoid_deriv(i)
            d_g = d_c * i * (1.0 - g ** 2)
            d_c_next = d_c * f

            d_gates = np.concatenate([d_i, d_f, d_g, d_o], axis=1)   # (B, 4H)
            d_W_ih += d_gates.T @ x_t
            d_W_hh += d_gates.T @ h_prev
            d_b_ih += d_gates.sum(axis=0)
            d_b_hh += d_gates.sum(axis=0)
            d_x_t = d_gates @ self.W_ih                               # (B, I)
            d_h_next = d_gates @ self.W_hh                            # (B, H)
            d_xs.append(d_x_t)

        d_x_all = np.stack(list(reversed(d_xs)), axis=1)              # (B, seq, I)
        return d_x_all, [d_W_ih, d_W_hh, d_b_ih, d_b_hh]


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return np.where(x >= 0,
                    1.0 / (1.0 + np.exp(-x)),
                    np.exp(x) / (1.0 + np.exp(x)))


def _sigmoid_deriv(s: np.ndarray) -> np.ndarray:
    """Derivative of sigmoid given sigmoid output s."""
    return s * (1.0 - s)


# ---------------------------------------------------------------------------
# Output layer (linear → sigmoid)
# ---------------------------------------------------------------------------

class LinearSigmoid:
    def __init__(self, in_size: int, seed: int = 0):
        rng = np.random.default_rng(seed)
        lim = math.sqrt(6.0 / (in_size + 1))
        self.W = rng.uniform(-lim, lim, (1, in_size)).astype(np.float32)
        self.b = np.zeros(1, dtype=np.float32)

    def parameters(self) -> list[np.ndarray]:
        return [self.W, self.b]

    def forward(self, h: np.ndarray) -> np.ndarray:
        """h: (batch, hidden) → probs: (batch,)"""
        self._h = h
        logit = h @ self.W.T + self.b               # (batch, 1)
        self._probs = _sigmoid(logit).ravel()
        return self._probs

    def backward(self, d_probs: np.ndarray) -> tuple[np.ndarray, list]:
        batch = self._h.shape[0]
        d_logit = (d_probs * self._probs * (1.0 - self._probs))[:, None]  # (B,1)
        d_W = (d_logit.T @ self._h) / batch        # (1, H)
        d_b = d_logit.sum(axis=0) / batch
        d_h = (d_logit @ self.W)                   # (B, H)
        return d_h, [d_W, d_b]


# ---------------------------------------------------------------------------
# Adam optimiser state
# ---------------------------------------------------------------------------

class Adam:
    def __init__(self, params: list[np.ndarray], lr=1e-3, betas=(0.9, 0.999), eps=1e-8):
        self.params = params
        self.lr = lr
        self.b1, self.b2 = betas
        self.eps = eps
        self.m = [np.zeros_like(p) for p in params]
        self.v = [np.zeros_like(p) for p in params]
        self.t = 0

    def step(self, grads: list[np.ndarray]):
        self.t += 1
        for p, g, m, v in zip(self.params, grads, self.m, self.v):
            m[:] = self.b1 * m + (1 - self.b1) * g
            v[:] = self.b2 * v + (1 - self.b2) * g ** 2
            m_hat = m / (1 - self.b1 ** self.t)
            v_hat = v / (1 - self.b2 ** self.t)
            p -= self.lr * m_hat / (np.sqrt(v_hat) + self.eps)


# ---------------------------------------------------------------------------
# Full model container
# ---------------------------------------------------------------------------

class LSTMModel:
    def __init__(self, input_size=N_FEATURES, hidden_size=HIDDEN_SIZE, seed=42):
        self.lstm = LSTMCell(input_size, hidden_size, seed=seed)
        self.head = LinearSigmoid(hidden_size, seed=seed + 1)
        all_params = self.lstm.parameters() + self.head.parameters()
        self.optim = Adam(all_params, lr=LEARNING_RATE, betas=BETAS, eps=EPS)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """X: (N, seq, features) → probs (N,)"""
        h, _ = self.lstm.forward(X)
        return self.head.forward(h)

    def train_step(self, X: np.ndarray, y: np.ndarray) -> float:
        """One mini-batch forward + backward. Returns scalar BCE loss."""
        probs = self.predict_proba(X)
        probs = np.clip(probs, 1e-7, 1 - 1e-7)
        loss = -np.mean(y * np.log(probs) + (1 - y) * np.log(1 - probs))

        # backward
        d_probs = -(y / probs - (1 - y) / (1 - probs))   # (N,) pre-mean
        d_h, grads_head = self.head.backward(d_probs)
        _, grads_lstm = self.lstm.backward(d_h)

        self.optim.step(grads_lstm + grads_head)
        return float(loss)

    # -- serialisation -------------------------------------------------------
    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        arrays = {
            "lstm_W_ih": self.lstm.W_ih,
            "lstm_W_hh": self.lstm.W_hh,
            "lstm_b_ih": self.lstm.b_ih,
            "lstm_b_hh": self.lstm.b_hh,
            "head_W": self.head.W,
            "head_b": self.head.b,
        }
        np.savez_compressed(str(path), **arrays)

    @classmethod
    def load(cls, path: Path, input_size=N_FEATURES, hidden_size=HIDDEN_SIZE) -> "LSTMModel":
        data = np.load(str(path))
        model = cls(input_size=input_size, hidden_size=hidden_size)
        model.lstm.W_ih = data["lstm_W_ih"]
        model.lstm.W_hh = data["lstm_W_hh"]
        model.lstm.b_ih = data["lstm_b_ih"]
        model.lstm.b_hh = data["lstm_b_hh"]
        model.head.W = data["head_W"]
        model.head.b = data["head_b"]
        return model


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_split(
    collection_dir: Path,
    split: str,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Load all sessions for a given split and return (X, y).
      X: float32 (N, SEQUENCE_LENGTH, N_FEATURES)   — None → 0.0
      y: float32 (N,)                                — ATTACK=1, BENIGN=0

    Only sequences whose target-bin label is ATTACK or BENIGN are included.
    """
    X_parts, y_parts = [], []

    for sess_dir in sorted(collection_dir.iterdir()):
        label_report = sess_dir / "label-export" / "report.json"
        if not label_report.exists():
            continue
        report = json.loads(label_report.read_text())
        if report.get("reserved_split") != split:
            continue

        sess_name = sess_dir.name

        # 1. Load labels keyed by (group_id, bin_index)
        label_idx: dict[tuple[str, int], str] = {}
        label_path = sess_dir / "label-export" / "labels.jsonl"
        with label_path.open() as fh:
            for line in fh:
                rec = json.loads(line)
                label_idx[(rec["group_id"], rec["bin_index"])] = rec["label"]

        # 2. Load bins keyed by (group_id, bin_index)
        bin_idx: dict[tuple[str, int], list] = {}
        bins_path = sess_dir / "feature-export" / "bins.jsonl"
        with bins_path.open() as fh:
            for line in fh:
                b = json.loads(line)
                feats = [0.0 if v is None else float(v) for v in b["features"]]
                bin_idx[(b["group_id"], b["bin_index"])] = feats

        # 3. Walk sequences
        seq_path = sess_dir / "feature-export" / "sequences.jsonl"
        n_loaded = 0
        with seq_path.open() as fh:
            for line in fh:
                s = json.loads(line)
                gid = s["group_id"]
                start = s["start_bin"]
                end_excl = s["end_bin_exclusive"]
                target_bin = end_excl - 1

                lbl = label_idx.get((gid, target_bin), "UNKNOWN")
                if lbl not in ("ATTACK", "BENIGN"):
                    continue

                # Build feature matrix for the 40-bin window
                window = np.zeros((SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
                ok = True
                for step, bin_i in enumerate(range(start, end_excl)):
                    feats = bin_idx.get((gid, bin_i))
                    if feats is None:
                        ok = False
                        break
                    window[step] = feats

                if not ok:
                    continue

                X_parts.append(window)
                y_parts.append(1.0 if lbl == "ATTACK" else 0.0)
                n_loaded += 1

        print(f"  {sess_name}: loaded {n_loaded} labelled sequences for split={split}",
              flush=True)

    if not X_parts:
        raise RuntimeError(f"No labelled sequences found for split={split}")

    X = np.stack(X_parts, axis=0)                   # (N, seq, feat)
    y = np.array(y_parts, dtype=np.float32)
    return X, y


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def fit_scaler(X_train: np.ndarray) -> StandardScaler:
    """Fit StandardScaler on train features (flattened time axis)."""
    N, T, F = X_train.shape
    flat = X_train.reshape(-1, F)
    scaler = StandardScaler()
    scaler.fit(flat)
    return scaler


def apply_scaler(X: np.ndarray, scaler: StandardScaler) -> np.ndarray:
    N, T, F = X.shape
    flat = X.reshape(-1, F)
    scaled = scaler.transform(flat).astype(np.float32)
    return scaled.reshape(N, T, F)


# ---------------------------------------------------------------------------
# Training loop
# ---------------------------------------------------------------------------

def train(
    model: LSTMModel,
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    epochs: int = EPOCHS,
    batch_size: int = BATCH_SIZE,
    patience: int = PATIENCE,
) -> dict:
    rng = np.random.default_rng(42)
    n_train = X_train.shape[0]
    best_auc = -1.0
    best_weights: bytes | None = None
    wait = 0
    history = []

    for epoch in range(1, epochs + 1):
        t0 = time.time()
        # Shuffle
        idx = rng.permutation(n_train)
        X_sh = X_train[idx]
        y_sh = y_train[idx]

        # Mini-batch training
        losses = []
        for start in range(0, n_train, batch_size):
            Xb = X_sh[start:start + batch_size]
            yb = y_sh[start:start + batch_size]
            loss = model.train_step(Xb, yb)
            losses.append(loss)

        train_loss = float(np.mean(losses))

        # Validation AUC (predict in one pass — no gradient needed)
        val_probs = []
        for start in range(0, X_val.shape[0], batch_size * 2):
            Xb = X_val[start:start + batch_size * 2]
            val_probs.append(model.predict_proba(Xb))
        val_probs_arr = np.concatenate(val_probs)
        val_auc = float(roc_auc_score(y_val, val_probs_arr))
        elapsed = time.time() - t0

        row = {
            "epoch": epoch,
            "train_loss": round(train_loss, 6),
            "val_auc": round(val_auc, 6),
            "elapsed_s": round(elapsed, 2),
        }
        history.append(row)
        print(f"  epoch {epoch:3d}/{epochs}  loss={train_loss:.4f}  "
              f"val_auc={val_auc:.4f}  ({elapsed:.1f}s)", flush=True)

        # Early stopping (save best weights)
        if val_auc > best_auc + 1e-5:
            best_auc = val_auc
            # Snapshot weights into an in-memory npz
            import io
            buf = io.BytesIO()
            np.savez_compressed(buf,
                                lstm_W_ih=model.lstm.W_ih,
                                lstm_W_hh=model.lstm.W_hh,
                                lstm_b_ih=model.lstm.b_ih,
                                lstm_b_hh=model.lstm.b_hh,
                                head_W=model.head.W,
                                head_b=model.head.b)
            best_weights = buf.getvalue()
            wait = 0
        else:
            wait += 1
            if wait >= patience:
                print(f"  Early stop at epoch {epoch} (no improvement for {patience} epochs).",
                      flush=True)
                break

    return {"best_val_auc": best_auc, "best_weights": best_weights, "history": history}


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def make_lstm_model(
    collection_dir: Path,
    output_dir: Path,
    hidden_size: int = HIDDEN_SIZE,
    epochs: int = EPOCHS,
    batch_size: int = BATCH_SIZE,
    patience: int = PATIENCE,
    seed: int = 42,
) -> dict:
    """Train LSTM and save artefacts. Returns metrics dict."""
    print("Loading train split…", flush=True)
    X_train, y_train = load_split(collection_dir, "train")
    print(f"  train: X={X_train.shape}  ATTACK={int(y_train.sum())}  "
          f"BENIGN={int((y_train == 0).sum())}", flush=True)

    print("Loading validation split…", flush=True)
    X_val, y_val = load_split(collection_dir, "validation")
    print(f"  val:   X={X_val.shape}  ATTACK={int(y_val.sum())}  "
          f"BENIGN={int((y_val == 0).sum())}", flush=True)

    # Normalise (scaler fitted on train only)
    print("Fitting scaler…", flush=True)
    scaler = fit_scaler(X_train)
    X_train = apply_scaler(X_train, scaler)
    X_val = apply_scaler(X_val, scaler)

    # Train
    print("Training…", flush=True)
    model = LSTMModel(input_size=N_FEATURES, hidden_size=hidden_size, seed=seed)
    result = train(model, X_train, y_train, X_val, y_val,
                   epochs=epochs, batch_size=batch_size, patience=patience)

    # Restore best weights
    if result["best_weights"] is not None:
        import io
        data = np.load(io.BytesIO(result["best_weights"]))
        model.lstm.W_ih = data["lstm_W_ih"]
        model.lstm.W_hh = data["lstm_W_hh"]
        model.lstm.b_ih = data["lstm_b_ih"]
        model.lstm.b_hh = data["lstm_b_hh"]
        model.head.W = data["head_W"]
        model.head.b = data["head_b"]

    # Save
    output_dir.mkdir(parents=True, exist_ok=True)
    model.save(output_dir / "lstm_weights.npz")

    import joblib
    joblib.dump(scaler, output_dir / "scaler.pkl")

    summary = {
        "best_val_auc": result["best_val_auc"],
        "train_sequences": int(X_train.shape[0]),
        "val_sequences": int(X_val.shape[0]),
        "train_attack": int(y_train.sum()),
        "train_benign": int((y_train == 0).sum()),
        "val_attack": int(y_val.sum()),
        "val_benign": int((y_val == 0).sum()),
        "hidden_size": hidden_size,
        "epochs_run": len(result["history"]),
        "sequence_length": SEQUENCE_LENGTH,
        "n_features": N_FEATURES,
        "history": result["history"],
    }
    (output_dir / "train_report.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"\nDone. Best val AUC = {result['best_val_auc']:.4f}", flush=True)
    print(f"Weights → {output_dir / 'lstm_weights.npz'}", flush=True)
    return summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Train temporal LSTM binary classifier (ATTACK vs BENIGN)."
    )
    p.add_argument(
        "--collection",
        type=Path,
        required=True,
        help="Root directory of the LSTM lab collection (e.g. artifacts/lstm-lab-collection-v1)",
    )
    p.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Directory to write lstm_weights.npz, scaler.pkl, train_report.json",
    )
    p.add_argument("--hidden-size", type=int, default=HIDDEN_SIZE)
    p.add_argument("--epochs", type=int, default=EPOCHS)
    p.add_argument("--batch-size", type=int, default=BATCH_SIZE)
    p.add_argument("--patience", type=int, default=PATIENCE)
    p.add_argument("--seed", type=int, default=42)
    return p


if __name__ == "__main__":
    args = _build_parser().parse_args()
    result = make_lstm_model(
        collection_dir=args.collection,
        output_dir=args.output,
        hidden_size=args.hidden_size,
        epochs=args.epochs,
        batch_size=args.batch_size,
        patience=args.patience,
        seed=args.seed,
    )
    sys.exit(0)
