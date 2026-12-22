# SIEM-Detection-Engineering
Microsoft Sentinel KQL, Splunk SPL, Sigma detection rules, MITRE ATT&amp;CK mapping, and automated security detection validation.

# SIEM Detection Engineering

[![Detection Engineering CI](https://github.com/baaqee03-ops/SIEM-Detection-Engineering/actions/workflows/siem-detection-ci.yml/badge.svg?branch=main)](https://github.com/baaqee03-ops/SIEM-Detection-Engineering/actions/workflows/siem-detection-ci.yml)

![Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-blue)
![Splunk](https://img.shields.io/badge/SIEM-Splunk-green)
![KQL](https://img.shields.io/badge/Language-KQL-purple)
![Sigma](https://img.shields.io/badge/Detection-Sigma-orange)
![Python](https://img.shields.io/badge/Python-3.12-blue)

## Project Overview

This repository demonstrates cross-platform
security detection engineering using Microsoft
Sentinel, Splunk, Sigma, and Python automation.

## Objectives

- Develop reusable security detection rules.
- Identify suspicious authentication activity.
- Detect potential password spraying.
- Map detections to MITRE ATT&CK.
- Validate detection logic using synthetic logs.
- Reduce false positives through detection tuning.
- Automate detection testing using GitHub Actions.

## Technologies

- Microsoft Sentinel
- Microsoft Defender XDR
- Splunk Enterprise
- Kusto Query Language (KQL)
- Search Processing Language (SPL)
- Sigma Detection Rules
- Python
- GitHub Actions

## Detection Use Cases

| Detection | MITRE ATT&CK |
|---|---|
| Repeated failed logins | T1110 |
| Potential password spraying | T1110.003 |

## Validation

Python tests validate equivalent detection logic
against synthetic security logs.

Live SIEM execution and production tuning are
documented separately.

## Author

baaqee03-ops

Cybersecurity Engineer | CompTIA Security+ | USMC Veteran
