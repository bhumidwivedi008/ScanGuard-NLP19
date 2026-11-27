import io
import csv
import zipfile
import requests
import pandas as pd

from .config import DATA_RAW, DATA_SAMPLE

UCI_SMS_URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
PHISH_EMAIL_URL = "https://raw.githubusercontent.com/rokibulroni/Phishing-Email-Dataset/main/PhishingEmailData.csv"


def download_sms():
    dest = DATA_RAW / "uci_sms" / "SMSSpamCollection"

    if dest.exists():
        return dest

    dest.parent.mkdir(parents=True, exist_ok=True)
    r = requests.get(UCI_SMS_URL, timeout=45)
    r.raise_for_status()

    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        name = next(n for n in z.namelist() if n.endswith("SMSSpamCollection"))
        dest.write_bytes(z.read(name))

    return dest


def download_phishing_email():
    dest = DATA_RAW / "phishing_email_public.csv"

    if dest.exists():
        return dest

    r = requests.get(PHISH_EMAIL_URL, timeout=45)
    r.raise_for_status()
    dest.write_bytes(r.content)

    return dest


def load_datasets(download=True):
    frames = []

    # Load locally downloaded UCI SMS dataset
    try:
        sms_path = DATA_RAW / "uci_sms" / "SMSSpamCollection"

        if not sms_path.exists() and download:
            sms_path = download_sms()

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

            print("UCI SMS records loaded:", len(sms))

    except Exception as e:
        print("SMS dataset loading failed:", e)

    # Load phishing email dataset
    if download:
        try:
            email_path = download_phishing_email()
            emails = pd.read_csv(email_path)

            textcol = next(
                (c for c in emails.columns
                 if c.lower() in {"email_content", "body", "text", "content"}),
                None
            )

            if textcol:
                emails["text"] = emails[textcol].fillna("").astype(str)

                labelcol = next(
                    (c for c in emails.columns if c.lower() == "label"),
                    None
                )

                emails["label"] = (
                    1 if labelcol is None
                    else emails[labelcol].map(
                        lambda v: 1 if str(v).strip().lower()
                        in {"1", "phishing", "spam", "scam", "fraud", "malicious"}
                        else 0
                    ).astype(int)
                )

                emails["source"] = "Public phishing email sample"
                emails["type"] = "email"

                frames.append(emails[["text", "label", "source", "type"]])

                print("Email records loaded:", len(emails))

        except Exception as e:
            print("Email dataset download failed:", e)

    sample = DATA_SAMPLE / "starter_messages.csv"

    if sample.exists():
        frames.append(pd.read_csv(sample))

    if not frames:
        raise RuntimeError("No dataset loaded. Check dataset files.")

    data = pd.concat(frames, ignore_index=True).fillna("")
    data["text"] = data["text"].astype(str).str.strip()
    data = data[data["text"].str.len() > 5]
    data = data.drop_duplicates(subset=["text", "label"])
    data["label"] = data["label"].astype(int)

    print("Total unique records:", len(data))
    print("Final label counts:")
    print(data["label"].value_counts())

    return data