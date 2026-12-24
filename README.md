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

Run these commands in Windows PowerShell from the project directory. Python 3.10 or newer and internet access to PyPI and GitHub are required.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -c "import sys; print(sys.executable)"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip check
python -c "import numpy, lightgbm; from thrember.features import PEFeatureExtractor; print('Dependencies OK; feature dimensions:', PEFeatureExtractor().dim)"
New-Item -ItemType Directory -Force builds | Out-Null
python main.py
```

Stop if an installation or verification command fails. After activation, the prompt usually starts with `(.venv)`. Check that the printed interpreter path ends with this project's `.venv\Scripts\python.exe`. Run the remaining commands in the same terminal. Configure your IDE to use `.venv/Scripts/python.exe` as well.

Activate the environment again whenever you open a new PowerShell terminal. To leave the environment, run `deactivate`.

`requirements.txt` installs the upstream `thrember` package directly from a GitHub source archive, including its dependencies. Git and a local `EMBER2024/` folder are not required. The upstream source currently follows its main branch rather than a pinned revision. Use an extractor version compatible with your model; equal feature dimensions alone do not guarantee compatible feature ordering.

The Polars compatibility runtime is included to avoid CPU feature detection problems encountered with the default runtime in some environments. See the [Polars installation guide](https://docs.pola.rs/user-guide/installation/).

### Signify import error

If `SignedPEFile` cannot be imported, activate the virtual environment and reinstall the requirements. `signify==0.7.1` is pinned because older thrember versions require both the pre-0.9 import API and the pre-0.8 certificate collection API. See the [upstream compatibility issue](https://github.com/FutureComputing4AI/EMBER2024/issues/13).

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -c "import sys; from signify.authenticode import SignedPEFile; from thrember.features import PEFeatureExtractor; print(sys.executable); print(PEFeatureExtractor().dim)"
```

### CertificateStore error on signed files

Older thrember versions slice a certificate collection that Signify 0.8+ exposes as an iterable CertificateStore. This can fail only when signed files are processed, even if the import check passes. The requirements pin Signify 0.7.1 for compatibility; see the [upstream issue](https://github.com/FutureComputing4AI/EMBER2024/issues/14). After reinstalling requirements, retry the affected file. Do not suppress this exception or replace signature features with zeros, as that changes the model input.

## Usage

1. Place the compatible model at `models/EMBER2024_PE.model`.
2. Create `builds/` if necessary and place PE files directly inside it.
3. Activate the virtual environment in your current terminal and run the analyzer:

```powershell
.\.venv\Scripts\Activate.ps1
python main.py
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
