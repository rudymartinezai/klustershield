# KlusterShield

Run 12 Kubernetes security checks and export a report for your team. KlusterShield inspects pod security labels, container settings, network policies, RBAC and service accounts. The scanner is written in Python and supports namespace or cluster scope.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11+-green.svg)](https://python.org)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.28+-326CE5.svg)](https://kubernetes.io)
[![NIST](https://img.shields.io/badge/NIST-800--218%20SSDF-orange.svg)](https://csrc.nist.gov/publications/detail/sp/800-218/final)
[![k3s](https://img.shields.io/badge/k3s-compatible-yellow.svg)](https://k3s.io)

[View an example report](docs/images/baseline-report.png) · [Read the control mapping](docs/nist-control-mapping.md) · [Explore the scanner](klustershield/scanner/engine.py)

## Try a read-only scan

Use Python 3.11 or newer. Choose a test cluster and a kubeconfig with read access. Check the current context before starting.

```sh
git clone https://github.com/rudymartinezai/klustershield.git
cd klustershield
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install --no-deps .
python -m klustershield.cli scan --help
kubectl config current-context
python -m klustershield.cli scan --namespace default --output reports/default.html
```

On Windows, activate the environment with `.\.venv\Scripts\Activate.ps1`. For JSON output, use `--output reports/default.json`. Output paths must stay under the current working directory. Existing reports at the same path are overwritten.

## Interpret a report

![Example cluster report showing a failed control, a warning and skipped checks](docs/images/baseline-report.png)

A scan exits with code 1 when the score falls below `--fail-below`, which defaults to 80. Review the error and skipped counts before using the result in CI. Skipped checks are excluded from the weighted score. The score describes the checks that ran. It cannot establish certification or full compliance with a framework.

## Other workflows

| Task | Starting point |
| --- | --- |
| Preview a namespace configuration | `python -m klustershield.cli provision --namespace demo --dry-run` |
| Inspect policy examples | [Network policies](manifests/network-policies/) and [Gatekeeper](manifests/gatekeeper/) |
| Explore an on-premises lab | [Proxmox setup guide](docs/proxmox-setup.md) |
| Work on tests | [Scanner smoke tests](tests/test_scanner_smoke.py) and [issue #2](https://github.com/rudymartinezai/klustershield/issues/2) |

The `enforce` and `audit` commands reference optional modules absent from this checkout. Start with `scan`. Keep cluster identifiers, credentials and internal reports out of public issues.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The project uses the [Apache 2.0 license](LICENSE).
