import io, zipfile, requests, pandas as pd
from pathlib import Path
from .config import DATA_RAW, DATA_SAMPLE

UCI_SMS_URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
PHISH_EMAIL_URL = "https://raw.githubusercontent.com/rokibulroni/Phishing-Email-Dataset/main/PhishingEmailData.csv"

def download_sms():
    dest=DATA_RAW/"sms_spam_collection.tsv"
    if dest.exists(): return dest
    r=requests.get(UCI_SMS_URL,timeout=45); r.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        name=next(n for n in z.namelist() if n.endswith("SMSSpamCollection"))
        dest.write_bytes(z.read(name))
    return dest

def download_phishing_email():
    dest=DATA_RAW/"phishing_email_public.csv"
    if dest.exists(): return dest
    r=requests.get(PHISH_EMAIL_URL,timeout=45); r.raise_for_status()
    dest.write_bytes(r.content); return dest

def load_datasets(download=True):
    frames=[]
    if download:
        try:
            p=download_sms(); sms=pd.read_csv(p,sep="\t",header=None,names=["label","text"])
            sms["label"]=(sms.label.astype(str).str.lower()=="spam").astype(int); sms["source"]="UCI SMS Spam Collection"; sms["type"]="sms"
            frames.append(sms[["text","label","source","type"]])
        except Exception as e: print("SMS dataset download failed:",e)
        try:
            p=download_phishing_email(); emails=pd.read_csv(p)
            textcol=next((c for c in emails.columns if c.lower() in {"email_content","body","text","content"}),None)
            if textcol:
                emails["text"]=emails[textcol].fillna("").astype(str)
                # This public source is phishing-only; add a legitimate subset from UCI spam corpus, if available.
                labelcol=next((c for c in emails.columns if c.lower()=="label"),None)
                emails["label"]=1 if labelcol is None else emails[labelcol].map(lambda v: 1 if str(v).strip().lower() in {"1","phishing","spam","scam","fraud","malicious"} else 0).astype(int)
                emails["source"]="Public phishing email sample"; emails["type"]="email"
                frames.append(emails[["text","label","source","type"]])
        except Exception as e: print("Email dataset download failed:",e)
    # Small included starter dataset means first run can train even when internet is unavailable.
    sample=DATA_SAMPLE/"starter_messages.csv"
    if sample.exists(): frames.append(pd.read_csv(sample))
    if not frames: raise RuntimeError("No dataset loaded. Check internet or starter dataset file.")
    data=pd.concat(frames,ignore_index=True).fillna("")
    data["text"]=data.text.astype(str).str.strip(); data=data[data.text.str.len()>5]
    data=data.drop_duplicates(subset=["text","label"])
    data["label"]=data.label.astype(int)
    return data
