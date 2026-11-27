"""Optional BiGRU model. Install requirements-deep.txt to train it."""
import re, json, pickle
from functools import lru_cache
from collections import Counter
from pathlib import Path
import numpy as np
import torch
from torch import nn
from torch.utils.data import Dataset, DataLoader
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from .datasets import load_datasets
from .config import MODELS, REPORTS

TOKEN_RE=re.compile(r"[a-zA-Z]+|\d+|[^\w\s]")
def tokenize(text): return TOKEN_RE.findall(str(text).lower())
class TextDataset(Dataset):
 def __init__(self,seqs,labels): self.seqs=seqs;self.labels=labels
 def __len__(self):return len(self.labels)
 def __getitem__(self,i):return torch.tensor(self.seqs[i],dtype=torch.long),torch.tensor(self.labels[i],dtype=torch.float32)
class BiGRU(nn.Module):
 def __init__(self,vocab_size,emb=96,hidden=96):
  super().__init__();self.embedding=nn.Embedding(vocab_size,emb,padding_idx=0);self.gru=nn.GRU(emb,hidden,batch_first=True,bidirectional=True);self.dropout=nn.Dropout(.3);self.fc=nn.Linear(hidden*2,1)
 def forward(self,x):
  e=self.embedding(x);o,_=self.gru(e);mask=(x!=0).unsqueeze(-1);pooled=(o*mask).sum(1)/mask.sum(1).clamp(min=1);return self.fc(self.dropout(pooled)).squeeze(-1)

def train_bigru(epochs=5):
    data = load_datasets(download=True)
    conflicts = data.groupby("text")["label"].nunique()
    data = data[~data["text"].isin(conflicts[conflicts > 1].index)].copy()

    texts = data["text"].astype(str).tolist()
    labels = data["label"].astype(int).to_numpy()
    indices = np.arange(len(texts))

    train_idx, test_idx = train_test_split(
        indices, test_size=0.20, random_state=42, stratify=labels
    )

    vocab = {"<PAD>": 0, "<UNK>": 1}
    counts = Counter(
        token for i in train_idx for token in tokenize(texts[i])
    )
    for token, _ in counts.most_common(15000):
        vocab.setdefault(token, len(vocab))

    maxlen = 160

    def encode(text):
        tokens = [vocab.get(t, 1) for t in tokenize(text)[:maxlen]]
        return (tokens + [0] * maxlen)[:maxlen]

    x_train = np.array([encode(texts[i]) for i in train_idx])
    x_test = np.array([encode(texts[i]) for i in test_idx])
    y_train, y_test = labels[train_idx], labels[test_idx]

    torch.manual_seed(42)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model = BiGRU(len(vocab)).to(device)

    trainloader = DataLoader(
        TextDataset(x_train, y_train), batch_size=64, shuffle=True
    )
    testloader = DataLoader(
        TextDataset(x_test, y_test), batch_size=128
    )

    optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
    loss_function = nn.BCEWithLogitsLoss()

    for epoch in range(epochs):
        model.train()
        total_loss = 0
        for x, y in trainloader:
            x, y = x.to(device), y.to(device)
            optimizer.zero_grad()
            loss = loss_function(model(x), y)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
        print(f"Epoch {epoch + 1}/{epochs}: loss={total_loss / max(1, len(trainloader)):.4f}")

    model.eval()
    predictions = []
    with torch.no_grad():
        for x, _ in testloader:
            probs = torch.sigmoid(model(x.to(device))).cpu().numpy()
            predictions.extend((probs >= 0.5).astype(int))

    metrics = {
        "model": "BiGRU",
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1_score": float(f1_score(y_test, predictions, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=[0, 1]).tolist(),
        "train_samples": len(train_idx),
        "test_samples": len(test_idx),
        "vocab_size": len(vocab),
        "epochs": epochs,
        "test_size": 0.20,
        "random_state": 42,
        "vocabulary_built_from": "training data only"
    }

    torch.save({
        "state_dict": model.state_dict(),
        "vocab": vocab,
        "maxlen": maxlen,
        "config": {"emb": 96, "hidden": 96}
    }, MODELS / "bigru.pt")

    (REPORTS / "bigru_metrics.json").write_text(json.dumps(metrics, indent=2))
    print(json.dumps(metrics, indent=2))
    return metrics

if __name__=='__main__':train_bigru()
@lru_cache(maxsize=1)
def load_bigru_model():
    device = "cuda" if torch.cuda.is_available() else "cpu"

    checkpoint = torch.load(
        MODELS / "bigru.pt",
        map_location=device
    )

    vocab = checkpoint["vocab"]
    maxlen = checkpoint["maxlen"]
    config = checkpoint["config"]

    model = BiGRU(
        len(vocab),
        emb=config["emb"],
        hidden=config["hidden"]
    ).to(device)

    model.load_state_dict(checkpoint["state_dict"])
    model.eval()

    return model, vocab, maxlen, device


def predict_bigru(text):
    model, vocab, maxlen, device = load_bigru_model()

    tokens = tokenize(text)
    sequence = [vocab.get(token, 1) for token in tokens[:maxlen]]
    sequence = sequence + [0] * (maxlen - len(sequence))

    x = torch.tensor([sequence], dtype=torch.long).to(device)

    with torch.no_grad():
        probability = torch.sigmoid(model(x)).item()

    return {
        "label": "SCAM / PHISHING" if probability >= 0.5 else "LIKELY SAFE",
        "scam_probability": round(probability * 100, 2),
        "safe_probability": round((1 - probability) * 100, 2)
    }
