import json, warnings
warnings.filterwarnings("ignore")
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_extraction import DictVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report
import joblib
from .config import MODEL_PATH, METRICS_PATH, REPORTS
from .datasets import load_datasets
from .features import extract_features

class FeatureExtractor:
    def fit(self, X, y=None): return self
    def transform(self, X): return [extract_features(t) for t in X]

def build_model():
    union=FeatureUnion([
        ("text_tfidf",TfidfVectorizer(max_features=45000,ngram_range=(1,2),min_df=1,sublinear_tf=True,strip_accents="unicode")),
        ("numeric_features",Pipeline([("extract",FeatureExtractor()),("dict",DictVectorizer())]))
    ])
    return Pipeline([("features",union),("classifier",LogisticRegression(max_iter=1200,class_weight="balanced",solver="liblinear"))])

def train(download=True):
    df=load_datasets(download=download)
    X=df.text.astype(str).values; y=df.label.astype(int).values
    if len(np.unique(y))<2: raise ValueError("Dataset must include both safe (0) and scam (1) labels. Add the starter CSV or download SMS data.")
    X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    model=build_model(); model.fit(X_train,y_train)
    pred=model.predict(X_test); prob=model.predict_proba(X_test)[:,1]
    metrics={"model":"TF-IDF + engineered features + Logistic Regression","samples_total":int(len(df)),"train_samples":int(len(X_train)),"test_samples":int(len(X_test)),"class_counts":{"safe":int((y==0).sum()),"scam":int((y==1).sum())},"accuracy":float(accuracy_score(y_test,pred)),"precision":float(precision_score(y_test,pred,zero_division=0)),"recall":float(recall_score(y_test,pred,zero_division=0)),"f1_score":float(f1_score(y_test,pred,zero_division=0)),"classification_report":classification_report(y_test,pred,target_names=["Safe","Scam"],zero_division=0,output_dict=True),"confusion_matrix":confusion_matrix(y_test,pred).tolist(),"dataset_sources":df.source.value_counts().to_dict()}
    joblib.dump(model,MODEL_PATH); METRICS_PATH.write_text(json.dumps(metrics,indent=2))
    cm=confusion_matrix(y_test,pred)
    fig,ax=plt.subplots(figsize=(5,4)); ax.imshow(cm); ax.set_title("Confusion Matrix"); ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.set_xticks([0,1],labels=["Safe","Scam"]); ax.set_yticks([0,1],labels=["Safe","Scam"])
    for i in range(2):
        for j in range(2): ax.text(j,i,str(cm[i,j]),ha="center",va="center")
    fig.tight_layout(); fig.savefig(REPORTS/"confusion_matrix.png",dpi=150); plt.close(fig)
    print(json.dumps({k:metrics[k] for k in ["samples_total","accuracy","precision","recall","f1_score","class_counts"]},indent=2))
    return metrics
if __name__=="__main__": train()
