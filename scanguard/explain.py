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
                "direction": "scam" if weight > 0 else "safe",
            }
            for term, weight in exp.as_list()
        ]

    except Exception as exc:
        return [{
            "term": "LIME unavailable",
            "weight": 0,
            "direction": "info",
            "detail": str(exc)[:300],
        }]


def explain_shap(text, model=None, max_features=12):
    try:
        model = model or load_model()
        base_model = model
        if hasattr(model, "calibrated_classifiers_") and model.calibrated_classifiers_:
            base_model = model.calibrated_classifiers_[0].estimator
        transformed = base_model.named_steps["features"].transform([str(text)])
        classifier = base_model.named_steps["classifier"]
        try:
            union = base_model.named_steps["features"]
            named = dict(union.transformer_list)
            text_names = [f"tfidf:{name}" for name in named["text_tfidf"].get_feature_names_out()]
            numeric = named["numeric_features"].named_steps["dict"]
            numeric_names = [f"feature:{name}" for name in numeric.get_feature_names_out()]
            feature_names = text_names + numeric_names
        except Exception:
            feature_names = [f"feature_{i}" for i in range(transformed.shape[1])]
        coefficients = classifier.coef_[0]
        row = transformed.toarray()[0]
        try:
            import shap
            values = shap.LinearExplainer(classifier, transformed).shap_values(transformed)
            if isinstance(values, list):
                contributions = values[1][0] if len(values) > 1 else values[0][0]
            else:
                arr = __import__("numpy").asarray(values)
                contributions = arr[0] if arr.ndim == 2 else arr
                if __import__("numpy").max(__import__("numpy").abs(contributions)) < 1e-12:
                    contributions = row * coefficients
        except Exception:
            contributions = row * coefficients
        ranked = sorted(
            ((str(feature_names[i]), float(contributions[i])) for i in range(len(contributions)) if row[i] != 0),
            key=lambda item: abs(item[1]), reverse=True,
        )[:max_features]
        return [{"term": term, "weight": weight, "direction": "scam" if weight > 0 else "safe"} for term, weight in ranked]
    except Exception as exc:
        return [{"term": "SHAP unavailable", "weight": 0, "direction": "info", "detail": str(exc)[:300]}]
