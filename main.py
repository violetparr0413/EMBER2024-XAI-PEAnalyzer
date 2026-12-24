
from pathlib import Path
import sys
import json

import numpy as np
import lightgbm as lgb
from thrember.features import PEFeatureExtractor


def json_default(obj):
    if isinstance(obj, np.ndarray):
        return obj.tolist()

    if isinstance(obj, np.generic):
        return obj.item()

    raise TypeError(f"Unsupported type: {type(obj)}")


def analyze_sample(model, extractor, data):

    # Extract raw features
    raw_features = extractor.raw_features(data)

    # Convert raw features into model input
    vector = extractor.process_raw_features(
        raw_features
    ).reshape(1, -1)

    # Check feature dimensions
    if vector.shape[1] != model.num_feature():
        raise ValueError(
            f"Feature dimension mismatch: "
            f"{vector.shape[1]} != {model.num_feature()}"
        )

    # Malware classification score
    score = float(model.predict(vector)[0])

    # Raw prediction score
    raw_score = float(
        model.predict(vector, raw_score=True)[0]
    )

    # Calculate SHAP contributions
    shap_values = model.predict(
        vector,
        pred_contrib=True
    )[0]

    baseline = float(shap_values[-1])

    # Group SHAP contributions
    contributions = {}
    offset = 0

    for feature in extractor.features:
        end = offset + feature.dim

        contributions[feature.name] = {
            "dimensions": feature.dim,
            "contribution": float(
                shap_values[offset:end].sum()
            )
        }

        offset = end

    if offset != len(shap_values) - 1:
        raise ValueError("SHAP dimension mismatch")

    # Extract human-readable feature values
    general = raw_features.get("general", {})
    sections = raw_features.get("section", {})
    strings = raw_features.get("strings", {})
    imports = raw_features.get("imports", {})
    exports = raw_features.get("exports", [])

    section_list = sections.get("sections", [])

    text_entropy = next(
        (
            section["entropy"]
            for section in section_list
            if section["name"].lower() == ".text"
        ),
        None
    )

    summary = {
        "file_size": len(data),
        "file_entropy": general.get("entropy"),
        "text_entropy": text_entropy,
        "section_count": len(section_list),
        "string_count": strings.get("numstrings"),
        "import_library_count": len(imports),
        "import_function_count": sum(
            len(functions)
            for functions in imports.values()
        ),
        "export_function_count": len(exports)
    }

    # Build analysis report
    report = {
        "malware_score": score,
        "raw_score": raw_score,
        "baseline": baseline,
        "feature_dimensions": int(vector.shape[1]),
        "summary": summary,
        "feature_contributions": contributions,
        "raw_features": raw_features
    }

    return report


def print_report(sample, report):

    print("\n" + "=" * 65)
    print(f"File: {sample.name}")
    print("=" * 65)

    print(f"Malware score: {report['malware_score']:.6f}")
    print(f"Raw score:     {report['raw_score']:.6f}")
    print(f"Baseline:      {report['baseline']:+.6f}")
    print(f"Dimensions:    {report['feature_dimensions']}")

    print("\n[Raw Feature Summary]")
    print("-" * 65)

    for name, value in report["summary"].items():

        if value is None:
            value = "N/A"

        elif isinstance(value, (float, np.floating)):
            value = f"{value:.6f}"

        print(f"{name:28s}: {value}")

    print("\n[Section Information]")
    print("-" * 65)

    sections = report["raw_features"].get(
        "section", {}
    ).get("sections", [])

    print(f"{'Name':12s} {'Size':>12s} {'Entropy':>12s}")

    for section in sections:
        print(
            f"{section['name']:12s} "
            f"{section['size']:12d} "
            f"{section['entropy']:12.4f}"
        )

    print("\n[SHAP Feature Contribution]")
    print("-" * 65)

    print(
        f"{'Feature Group':24s} "
        f"{'Dimensions':>10s} "
        f"{'Contribution':>14s}"
    )

    for name, info in report["feature_contributions"].items():

        print(
            f"{name:24s} "
            f"{info['dimensions']:10d} "
            f"{info['contribution']:+14.6f}"
        )


def main():

    base_dir = Path(__file__).resolve().parent

    model_path = (
        base_dir / "models" / "EMBER2024_PE.model"
    )

    builds_dir = base_dir / "builds"
    reports_dir = base_dir / "reports"

    if not model_path.is_file():

        print(
            f"Model not found: {model_path}",
            file=sys.stderr
        )

        return 1

    if not builds_dir.is_dir():

        print(
            f"Directory not found: {builds_dir}",
            file=sys.stderr
        )

        return 1

    reports_dir.mkdir(parents=True, exist_ok=True)

    extensions = {".exe", ".dll", ".sys", ".ocx"}

    samples = sorted(
        path for path in builds_dir.iterdir()
        if path.is_file()
        and path.suffix.lower() in extensions
    )

    if not samples:
        print("No PE files found.")
        return 0

    model = lgb.Booster(
        model_file=str(model_path)
    )

    extractor = PEFeatureExtractor()

    failed = False

    for sample in samples:

        try:
            data = sample.read_bytes()

            report = analyze_sample(
                model,
                extractor,
                data
            )

            print_report(sample, report)

            output_path = (
                reports_dir / f"{sample.name}.json"
            )

            output_path.write_text(
                json.dumps(
                    report,
                    indent=2,
                    ensure_ascii=False,
                    default=json_default
                ),
                encoding="utf-8"
            )

            print(f"\nReport saved: {output_path}")

        except Exception as e:

            print(
                f"{sample.name}: Error: {e}",
                file=sys.stderr
            )

            failed = True

    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
