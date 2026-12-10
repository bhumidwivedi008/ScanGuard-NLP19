import csv
import pandas as pd

from .config import DATA_RAW, DATA_SAMPLE


def load_datasets(download=False):
    frames = []

    # 1. Load UCI SMS Spam Collection
    sms_path = DATA_RAW / "uci_sms" / "SMSSpamCollection"

    if sms_path.exists():
        sms = pd.read_csv(
            sms_path,
            sep="\t",
            header=None,
            names=["label", "text"],
            quoting=csv.QUOTE_NONE
        )

        sms["label"] = (
            sms["label"].astype(str).str.strip().str.lower() == "spam"
        ).astype(int)

        sms["source"] = "UCI SMS Spam Collection"
        sms["type"] = "sms"

        frames.append(sms[["text", "label", "source", "type"]])
        print("SMS records loaded:", len(sms))
    else:
        print("UCI SMS dataset not found.")

    # 2. Load cleaned, labelled phishing email dataset
    email_path = DATA_RAW / "clean_phishing_emails.csv"

    if email_path.exists():
        emails = pd.read_csv(email_path)

        emails = emails[["text", "label", "source", "type"]].copy()
        emails["label"] = emails["label"].astype(int)

        # Only valid email labels: 0 = legitimate, 1 = phishing
        emails = emails[emails["label"].isin([0, 1])]

        frames.append(emails)
        print("Email records loaded:", len(emails))
    else:
        print("Clean labelled email dataset not found.")

    # 3. Load starter examples if present
    sample_path = DATA_SAMPLE / "starter_messages.csv"

    if sample_path.exists():
        sample = pd.read_csv(sample_path)

        required = {"text", "label"}
        if required.issubset(sample.columns):
            if "source" not in sample.columns:
                sample["source"] = "Starter examples"
            if "type" not in sample.columns:
                sample["type"] = "sample"

            frames.append(sample[["text", "label", "source", "type"]])

    # 3b. Load explicit hard-negative banking examples
    hard_negative_path = DATA_SAMPLE / "banking_hard_negatives.csv"
    if hard_negative_path.exists():
        hard_negatives = pd.read_csv(hard_negative_path)
        required = {"text", "label", "source", "type"}
        if required.issubset(hard_negatives.columns):
            hard_negatives["label"] = pd.to_numeric(hard_negatives["label"], errors="coerce")
            hard_negatives = hard_negatives[hard_negatives["label"].isin([0, 1])]
            frames.append(hard_negatives[["text", "label", "source", "type"]])
            print("Hard-negative records loaded:", len(hard_negatives))

    if not frames:
        raise RuntimeError("No dataset loaded. Check dataset files.")

    # 4. Combine datasets
    data = pd.concat(frames, ignore_index=True).fillna("")

    data["text"] = data["text"].astype(str).str.strip()
    data["label"] = pd.to_numeric(data["label"], errors="coerce")

    data = data.dropna(subset=["label"])
    data["label"] = data["label"].astype(int)

    data = data[data["label"].isin([0, 1])]
    data = data[data["text"].str.len() >= 4]

    # 5. Remove exact duplicate text + label pairs
    data = data.drop_duplicates(subset=["text", "label"])

    # Detect conflicting labels
    conflicts = data.groupby("text")["label"].nunique()
    conflicts = conflicts[conflicts > 1]

    if len(conflicts):
        print("Conflicting text labels found:", len(conflicts))
        data = data[~data["text"].isin(conflicts.index)]

    data = data.reset_index(drop=True)

    print("\nTOTAL UNIQUE RECORDS:", len(data))
    print("\nFINAL LABEL COUNTS:")
    print(data["label"].value_counts())

    print("\nSOURCE COUNTS:")
    print(data["source"].value_counts())

    print("\nMESSAGE TYPE COUNTS:")
    print(data["type"].value_counts())

    return data
