# Security Policy

## Reporting a Vulnerability

**Do not open public GitHub issues for security vulnerabilities.**

Please report security vulnerabilities privately through GitHub Private Vulnerability Reporting / Security Advisories on the `Kesab2909/ratchet` repository:

- Navigate to the **Security** tab of `Kesab2909/ratchet` and select **Report a vulnerability**.
- Include a clear description of the issue, reproduction steps, affected versions, and potential impact.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| v1.x    | :white_check_mark: |
| < v1.0  | :x:                |

## Response SLAs

- **Acknowledgment:** Within **48 hours** of receipt.
- **Triage & Assessment:** Within **7 days** of receipt.
- **Coordinated Disclosure:** We will coordinate remediation, release timelines, and advisory publication with the reporter before any public disclosure.

## Scope Boundaries

Ratchet is a **pre-merge CI policy gate** that evaluates repository changes, baselines, and signed evidence artifacts prior to merge.

- **In scope:** Policy evaluation bypasses, baseline/evidence integrity or signature verification flaws, CLI input/flag parsing vulnerabilities, and supply-chain or build-reproducibility issues in `ratchet`.
- **Out of scope:** Runtime agent containment, sandboxing, and host/process isolation — those responsibilities belong to **CellBlock**.
