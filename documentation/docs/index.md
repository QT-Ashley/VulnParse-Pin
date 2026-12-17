# VulnParse-Pin Documentation Index

Welcome to the VulnParse-Pin documentation index! This page serves as a comprehensive guide to all the documentation available for VulnParse-Pin, organized into sections for easy navigation. Whether you're new to VulnParse-Pin or looking to deepen your understanding, you'll find resources here to help you get started and explore the technical details.

## What's Proven & New in v2.2.0

- **Proven Accuracy, Per-Scanner & 1M-Scale Validation:** Explore the offline-reproducible 4-layer validation campaign (`46.03%` alert-volume reduction vs. `CVSS >= 7.0`, `1.0` dedup F1 with `0` false merges, `7,687.66–37,983.69` findings/s across 11 parser streams, `88.70%` 9-format fusion compression, `3,841.06–7,899.12` records/s across 11 CMDB compilers, and `1,000,000`-finding full-lifecycle scale on 32 GB Linux) in [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md) and the sanitized public reports under [`examples/v22-accuracy-and-scale-reports/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports).
- **Automated CISA BOD 26-04 "3-Day Tier" Forensic Triage (`vpp triage`):** Route 3-day vulnerabilities across `7` shipped CISA 6-step YAML playbooks (`triage_archetype_v1_core` ML router + zero-interpolation PowerShell/POSIX collectors + vendor DFIR guides), seal HMAC-verified `TriageEvidenceManifest@1.0` bundles, and enforce DB-backed `forensic_evidence` deferral gates. Start with the [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md) or inspect the [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md).
- **6-Domain Operational Workflows:** Put `vpp` to work across scanner assessment, federal BOD 26-04 triage, CI/CD PR gates, air-gapped intel sync, scoped MCP/browser workbench review, and closed-loop remediation with [Workflow Examples](Workflow%20Examples.md) and [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md).

## Start here

- [Overview](Overview.md)
- [Installation](Installation.md)
- [Getting Started In 5 Minutes](Getting%20Started%20In%205%20Minutes.md)
- [5-Minute Quickstart: Solo SysAdmin & Power Users](Quickstart%20-%20Solo%20SysAdmin%20and%20Power%20Users.md)
- [5-Minute Quickstart: MSP & Pentester](Quickstart%20-%20MSP%20and%20Pentester.md)
- [5-Minute Quickstart: DevSecOps, CI & SRE](Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md)
- [5-Minute Quickstart: FCEB Operators](Quickstart%20-%20FCEB%20Operators.md)
- [Operator Tutorial](Operator%20Tutorial.md)
- [Usage](Usage.md)
- [Workflow Examples](Workflow%20Examples.md)
- [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md)
- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [Deployment Options](Deployment%20Options.md)
- [Upgrade and Migration](Upgrade%20and%20Migration.md)
- [Troubleshooting](Troubleshooting.md)
- [Output Interpretation](Output%20Interpretation.md)
- [RunManifest Overview](RunManifest.md)
- [Input Scan Schemas](Input_Scan_Schemas.md)
- [ScanResult Schema](ScanResult_Schema.md)

## Product and strategy

- [Why VulnParse-Pin Exists](Why%20VulnParse-Pin%20Exists.md)
- [Mission Statement](Mission%20Statement.md)
- [How Does it Bring Value (Value Proof Analysis)](Value_Proof_Analysis.md)
- [Operational Lab Validation (6-Scanner Case Study)](Operational_Validation_Case_Study.md)
- [CVSS vs VulnParse Scoring Comparison](CVSS_vs_VulnParse_Scoring_Comparison.md)
- [Value Proposition One Pager](Value_Proposition_One_Pager.md)
- [Licensing](Licensing.md)

## Technical internals

- [Architecture](Architecture.md)
- [Features](Features.md)
- [Extension Playbooks](Extension%20Playbooks.md)
- [Enrichment Seam Contract](Enrichment%20Seam%20Contract.md)
- [Enrichment Deep Dive](Enrichment%20Deep%20Dive.md)
- [Config Seam Contract](Config%20Seam%20Contract.md)
- [Detection and Parsing](Detection%20and%20Parsing.md)
- [Pipeline System](Pipeline%20System.md)
- [Pass Phases](Pass%20Phases.md)
- [Identity Contract](Identity%20Contract.md)
- [Nmap Context Deep Dive](Nmap%20Context%20Deep%20Dive.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
- [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)
- [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md)
- [ACI Feature Explanation](ACI%20Feature%20Explanation.md)
- [ACI Rule Authoring Tutorial](ACI%20Rule%20Authoring%20Tutorial.md)
- [ACI Technical Deep Dive](ACI%20Technical%20Deep%20Dive.md)
- [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)

## Security and governance

- [Security Features](Security%20Features.md)
- [Threat Model](Threat%20Model.md)
- [Known Limitations](Known%20Limitations.md)
- [ADR Workflow](ADR%20Workflow.md)
- [ADR Template](adr/ADR-Template.md)
- [ADR-0001: Config Seam Architecture](adr/ADR-0001-config-seam.md)
- [ADR-0002: Enrichment Seam Architecture](adr/ADR-0002-enrichment-seam.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 Workbench Seam](adr/ADR-0003-mcp-agentic-seam.md)
- [ADR-0004: Explainable Offline ML Seam](adr/ADR-0004-explainable-offline-ml.md)
- [ADR-0005: Closed-Loop Remediation Handoff & Zero-Server GitOps Seam](adr/ADR-0005-remediation-handoff-and-gitops.md)
- [ADR-0006: OCSF Cloud Ingestion, Native VEX Governance & Extended Intelligence Seam](adr/ADR-0006-ocsf-and-vex-governance.md)
- [Architecture Review Checklist](Architecture%20Review%20Checklist.md)
- [Deprecation and Versioning Policy](Deprecation%20and%20Versioning%20Policy.md)

## Operations and performance

- [Configs](Configs.md)
- [Testing Guide](Testing%20Guide.md)
- [Performance Optimizations](Performance%20Optimizations.md)
- [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)
- [Benchmarks](Benchmarks.md)
- [Presentation Overlays](Presentation%20Overlays.md)
- [RunManifest Technical Deep Dive](RunManifest_Technical.md)
