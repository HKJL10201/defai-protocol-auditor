#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
rm -rf results
python3 x402_auditor.py --repo-list repos.txt --out results --print-summary
printf '\nReports:\n'
find results -name report.md -print
printf '\nCSV summary:\n'
cat results/all_findings.csv
