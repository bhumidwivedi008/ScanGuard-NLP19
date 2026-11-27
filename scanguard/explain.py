
from .predict import load_model


def explain_text(text, model=None, max_features=8):
    try:
        from lime.lime_text import LimeTextExplainer

        model = model or load_model()

        explainer = LimeTextExplainer(
            class_names=["Safe", "Scam"],
            random_state=7
        )

        exp = explainer.explain_instance(
            str(text),
            model.predict_proba,
            num_features=max_features,
            num_samples=100
        )

        return [
            {
                "term": term,
                "weight": float(weight),
                "direction": "scam" if weight > 0 else "safe"
            }
            for term, weight in exp.as_list()
        ]

    except Exception as exc:
        return [{
            "term": "LIME unavailable",
            "weight": 0,
            "direction": "info",
            "detail": str(exc)
        }]
