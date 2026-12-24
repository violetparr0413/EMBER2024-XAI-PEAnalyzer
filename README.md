# EMBER2024 XAI PE Analyzer

A Python command-line tool for static analysis of Windows Portable Executable (PE) files using an EMBER2024 LightGBM model. It extracts features with `thrember`, computes a malware score, and explains the prediction through SHAP contributions grouped by feature category. Input files are read as bytes and are not executed.

## Features

- Analyze `.exe`, `.dll`, `.sys`, and `.ocx` files.
- Display the model score, raw score, and SHAP baseline.
- Summarize file size, entropy, sections, strings, imports, and exports.
- Show section sizes and entropy values.
- Export raw features and grouped SHAP contributions as JSON.
- Check feature dimensions against the model before prediction.

## Project structure

```text
EMBER2024-XAI-PEAnalyzer/
|-- main.py
|-- README.md
|-- models/
|   `-- EMBER2024_PE.model
|-- builds/                 # Input PE files
|-- reports/                # Generated JSON reports
```

The model must be available at `models/EMBER2024_PE.model`. The analyzer does not train or download models automatically. The EMBER2024 dataset is not required for inference.

## Setup

The bundled upstream package declares Python 3.10 or newer. From the project directory, create a virtual environment and install the dependencies. The following commands use Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
```

If the `EMBER2024/` source checkout is present:

```powershell
.\.venv\Scripts\python.exe -m pip install ./EMBER2024
.\.venv\Scripts\python.exe -m pip install numpy lightgbm
```

If the source checkout is absent, obtain it from the upstream repository before running the installation commands above:

```powershell
git clone https://github.com/FutureComputing4AI/EMBER2024.git EMBER2024
```

Use an extractor version compatible with your model. Matching feature dimensions is necessary, but does not by itself guarantee matching feature definitions or ordering.

### Is the EMBER2024 folder required?

`main.py` imports `PEFeatureExtractor` from the installed `thrember` package; it does not load code or data directly from `EMBER2024/`. After a regular installation with `pip install ./EMBER2024`, this folder is optional for running the analyzer. Keep it if you want to inspect or modify the upstream code or reinstall from that local source.

An editable installation (`pip install -e ./EMBER2024`) still depends on the source folder. Before removing a checkout used by an editable installation, reinstall the package without `-e`. Keep the model in `models/` regardless of whether you retain the source checkout.

## Usage

1. Place the compatible model at `models/EMBER2024_PE.model`.
2. Create `builds/` if necessary and place PE files directly inside it.
3. Run the analyzer:

```powershell
.\.venv\Scripts\python.exe main.py
```

Paths are resolved relative to `main.py`. The script scans only the top level of `builds/`, accepts extensions case-insensitively, and processes matching files in sorted order. It does not accept command-line options or scan subdirectories.

For an input named `example.exe`, the JSON report is written to `reports/example.exe.json`. The `reports/` directory is created automatically, and an existing report with the same name is overwritten.

## Report contents

| Field | Meaning |
| --- | --- |
| `malware_score` | Model prediction; for the intended binary classifier, higher values indicate greater predicted maliciousness. |
| `raw_score` | Raw model prediction before the binary probability transformation. |
| `baseline` | SHAP expected value in raw-score space. |
| `feature_dimensions` | Number of extracted model input features. |
| `summary` | Human-readable file, section, string, import, and export statistics. |
| `feature_contributions` | Dimension count and summed SHAP contribution for each feature group. |
| `raw_features` | Extracted raw features, including the sample SHA-256 hash. |

For the intended binary model, positive SHAP contributions push the raw score toward the malicious class, and negative contributions push it toward the benign class. The baseline plus all grouped contributions should approximately equal `raw_score`, subject to floating-point precision. Contributions are in raw-score space, not probability percentage points.

The script reports scores without applying a benign/malicious decision threshold. Missing summary values appear as `N/A` in the console and `null` in JSON.

## Troubleshooting

- **Missing `thrember`, `numpy`, or `lightgbm`:** Install dependencies using the same Python interpreter that runs `main.py`.
- **Model not found:** Check `models/EMBER2024_PE.model`.
- **Directory not found:** Create `builds/` beside `main.py`.
- **No PE files found:** Put supported files directly inside `builds/`.
- **Feature dimension mismatch:** Check that the extractor and model use compatible feature definitions.
- **Per-file error:** The script prints the error and continues with the remaining samples. It exits with code `1` if any sample fails, or if the model or input directory is missing. A run with no matching files exits with code `0`.

## Upstream project

The feature extractor and EMBER2024 resources come from [FutureComputing4AI/EMBER2024](https://github.com/FutureComputing4AI/EMBER2024). Refer to the upstream project for its license and dataset/model documentation.
