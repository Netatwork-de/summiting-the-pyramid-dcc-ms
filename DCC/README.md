# Detection Coverage Calculator

The Detection Coverage Calculator analyzes [Sigma](https://sigmahq.io/) rules, Microsoft Sentinel analytics rules, and Microsoft Defender custom detection rules. It produces an Excel workbook that connects analytics to ATT&CK technique implementations, scores analytic fields for robustness and precision, and adds OCSF event/field context where available.

## Requirements

- Python 3.10 or newer
- The included reference workbooks:
  - `scoring_dictionary.xlsx`
  - `implementation_catalog_with_attack_components.xlsx`
  - `mappings.xlsx`

Install the Python dependencies:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

On Windows, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

## Usage

Run the script from this directory and give it a supported analytic file, a directory, a glob, or a GitHub URL. Supported formats are Sigma `.yml`/`.yaml`, Microsoft Sentinel ARM `.json`, and Defender custom detection `.bicep`.

```sh
python3 coveragecalculator.py path/to/rule.yml
```

For the included Microsoft examples, run:

```sh
python3 coveragecalculator.py test_analytics/microsoft
```

Sentinel and Defender KQL query text is preserved, and predicate field references are extracted for the existing DCC scoring pipeline. KQL query logic itself is not semantically evaluated; Microsoft analytic scores therefore represent extracted-field scoring, not a validation of the detection logic.

The adapter recognizes the published Defender XDR advanced-hunting tables and reads Sentinel/Log Analytics table references generically, so built-in connector tables aren't limited to a hard-coded allowlist. It extracts fields used in predicates, join keys, and `extend`/`let` aliases. Table-specific schema validation is not performed because Sentinel table availability and connector schemas vary by workspace.

The scoring dictionary includes 310 table-specific Defender XDR field equivalences across 65 of the 66 inventoried tables. Scores and OCSF mappings are reused from the equivalent Sigma field where available; the `Equivalent Sigma Field` and `Mapping Basis` columns make the crosswalk auditable. `DeviceTvmInfoGatheringKB` is included for inventory coverage but has no validated Sigma equivalent. Rules querying Defender XDR tables use those table-specific rows, and ambiguous field mappings across joined tables remain unscored. Defender fields without a validated equivalent remain unscored rather than inheriting an unrelated Sigma score.

The table coverage follows Microsoft's [Defender XDR advanced-hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables) and [Azure Monitor Logs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-category).

For example, process the SigmaHQ Windows process-access rules directly from GitHub:

```sh
python3 coveragecalculator.py \
  "https://github.com/SigmaHQ/sigma/tree/master/rules/windows/process_access"
```

Multiple inputs may be supplied either positionally or with `--analytic` (the `--analytic-yaml` option remains available):

```sh
python3 coveragecalculator.py rules/windows/*.yml --analytic rules/custom_rule.bicep
```

The default output is `outputs/consolidated_analysis.xlsx`. Set a different output prefix with `--out-prefix`:

```sh
python3 coveragecalculator.py rules/ --out-prefix outputs/windows_coverage
```

This writes `outputs/windows_coverage.xlsx`.

## Output workbook

The generated workbook contains these worksheets:

- `Summary` — source information and aggregate results.
- `Implementations` — ATT&CK implementation coverage and matching analytics.
- `Technique Coverage` — per-technique implementation coverage.
- `Analytic Scores` — robustness and precision scores for each analytic.
- `Field Scores` — field-level scoring and match details.
- `OCSF Context` — matching log-source, Event ID, data-component, and OCSF context.

## Reference data and options

By default, the script reads the three reference workbooks stored beside it. You can provide updated versions or select worksheet names when needed:

```sh
python3 coveragecalculator.py rule.yml \
  --scoring-workbook data/scoring_dictionary.xlsx \
  --scoring-sheet "New Scores" \
  --implementation-catalog data/implementation_catalog.xlsx \
  --attack-sheet "Implementations" \
  --ocsf-mapping-workbook data/mappings.xlsx \
  --event-field-sheet "OCSF Mappings"
```

`--event-field-data` accepts either an Excel workbook or CSV file. The OCSF mapping input can be omitted by passing no mapping file only when adapting the script; the supplied mapping workbook is used by default.

For private GitHub repositories or to avoid unauthenticated GitHub API limits, set `GITHUB_TOKEN` before running the script:

```sh
export GITHUB_TOKEN=your_token
python3 coveragecalculator.py "https://github.com/OWNER/REPOSITORY/tree/BRANCH/path"
```

Run `python3 coveragecalculator.py --help` for the complete list of options.

## Troubleshooting

- **Missing dependency:** rerun `python3 -m pip install -r requirements.txt` in the active virtual environment.
- **No analytic files found:** verify that the path, glob, or GitHub tree URL points to supported rule files.
- **Missing worksheet or columns:** use the corresponding `--*-sheet` option, or verify that the replacement reference file has the expected schema.
