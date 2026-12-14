-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2025-2026 Quashawn Ashley
-- VulnParse-Pin (vpp) v2.0.0 DuckDB Workspace Schema

CREATE TABLE IF NOT EXISTS runs (
    run_id VARCHAR PRIMARY KEY,
    created_at_utc VARCHAR NOT NULL,
    vpp_version VARCHAR,
    profile VARCHAR,
    config_sha256 VARCHAR,
    assets_sha256 VARCHAR,
    decisions_sha256 VARCHAR,
    intel_metadata_json VARCHAR,
    manifest_digest VARCHAR,
    input_files_json VARCHAR,
    baseline_run_id VARCHAR,
    vex_sha256 VARCHAR
);

CREATE TABLE IF NOT EXISTS assets (
    run_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    canonical_key VARCHAR NOT NULL,
    hostname VARCHAR,
    ip_address VARCHAR,
    target_uri VARCHAR,
    image_or_repo VARCHAR,
    os VARCHAR,
    declared_criticality VARCHAR,
    derived_criticality VARCHAR,
    internet_facing BOOLEAN,
    owner VARCHAR,
    env_tags_json VARCHAR,
    inventory_status VARCHAR,
    matched_rule_id VARCHAR,
    open_ports_json VARCHAR,
    PRIMARY KEY (run_id, asset_id)
);

CREATE TABLE IF NOT EXISTS asset_aliases (
    run_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    alias_type VARCHAR NOT NULL,
    alias_value VARCHAR NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    run_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    scoring_track VARCHAR NOT NULL,
    primary_cve VARCHAR,
    cves_json VARCHAR,
    cwes_json VARCHAR,
    ghsa_ids_json VARCHAR,
    title VARCHAR NOT NULL,
    description VARCHAR,
    solution VARCHAR,
    plugin_output VARCHAR,
    affected_port INTEGER,
    protocol VARCHAR,
    service_name VARCHAR,
    location_uri VARCHAR,
    line_number INTEGER,
    package_purl VARCHAR,
    scanner_severity VARCHAR,
    scanner_cvss_score DOUBLE,
    scanner_cvss_vector VARCHAR,
    detection_mode VARCHAR,
    signal_reliability DOUBLE,
    ingestion_confidence DOUBLE,
    fidelity_tier VARCHAR,
    source_format VARCHAR,
    references_json VARCHAR,
    tags_json VARCHAR,
    exploit_evidence BOOLEAN,
    is_deduplicated BOOLEAN NOT NULL DEFAULT FALSE,
    source_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (run_id, finding_id)
);

CREATE TABLE IF NOT EXISTS finding_evidence (
    run_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    evidence_idx INTEGER NOT NULL,
    source_format VARCHAR,
    scanner_sig VARCHAR,
    raw_severity VARCHAR,
    raw_cvss DOUBLE,
    raw_location VARCHAR,
    evidence_excerpt VARCHAR
);

CREATE TABLE IF NOT EXISTS finding_cves (
    run_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    cve_id VARCHAR NOT NULL,
    PRIMARY KEY (run_id, finding_id, cve_id)
);

CREATE TABLE IF NOT EXISTS enrichment_snapshots (
    run_id VARCHAR NOT NULL,
    cve_id VARCHAR NOT NULL,
    cvss_score DOUBLE,
    cvss_vector VARCHAR,
    cvss_version VARCHAR,
    cvss_provenance VARCHAR,
    epss_score DOUBLE,
    epss_percentile DOUBLE,
    epss_model_version VARCHAR,
    epss_date VARCHAR,
    in_kev BOOLEAN,
    kev_date_added VARCHAR,
    kev_due_date VARCHAR,
    kev_ransomware VARCHAR,
    kev_required_action VARCHAR,
    verified_exploit BOOLEAN,
    heuristic_exploit_mention BOOLEAN,
    exploit_refs_json VARCHAR,
    ghsa_ids_json VARCHAR,
    osv_ids_json VARCHAR,
    enrichment_confidence DOUBLE,
    sources_json VARCHAR,
    epss_delta_7d DOUBLE,
    epss_delta_30d DOUBLE,
    epss_slope DOUBLE,
    pre_kev_score DOUBLE,
    pre_kev_flag BOOLEAN DEFAULT FALSE,
    pre_kev_reasons_json VARCHAR DEFAULT '[]',
    in_vulncheck_kev BOOLEAN DEFAULT FALSE,
    vulncheck_ransomware BOOLEAN DEFAULT FALSE,
    euvd_id VARCHAR,
    euvd_exploited BOOLEAN DEFAULT FALSE,
    euvd_score DOUBLE,
    PRIMARY KEY (run_id, cve_id)
);

CREATE TABLE IF NOT EXISTS aci_signals (
    run_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    capabilities_json VARCHAR,
    chains_json VARCHAR,
    matched_tokens_json VARCHAR,
    confidence DOUBLE,
    uplift_score DOUBLE,
    ml_capabilities_json VARCHAR DEFAULT '{}',
    ml_attributions_json VARCHAR DEFAULT '[]',
    ml_confidence DOUBLE,
    ml_model_id VARCHAR,
    PRIMARY KEY (run_id, finding_id)
);

CREATE TABLE IF NOT EXISTS scores (
    run_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    scoring_track VARCHAR NOT NULL,
    raw_risk_score DOUBLE,
    operational_score DOUBLE,
    risk_band VARCHAR,
    score_trace_json VARCHAR,
    PRIMARY KEY (run_id, finding_id)
);

CREATE TABLE IF NOT EXISTS triage_decisions (
    run_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    profile VARCHAR,
    priority_tier VARCHAR,
    oal_compat VARCHAR,
    ssvc_action VARCHAR,
    sla_bucket VARCHAR,
    sla_days INTEGER,
    decision_status VARCHAR,
    decision_id VARCHAR,
    assumed_state_json VARCHAR,
    rationale_summary VARCHAR,
    vex_status VARCHAR,
    vex_statement_id VARCHAR,
    vex_rationale VARCHAR,
    PRIMARY KEY (run_id, finding_id)
);

CREATE TABLE IF NOT EXISTS diff_events (
    diff_id VARCHAR NOT NULL,
    base_run_id VARCHAR NOT NULL,
    target_run_id VARCHAR NOT NULL,
    category VARCHAR NOT NULL,
    finding_id VARCHAR,
    asset_id VARCHAR,
    cve_id VARCHAR,
    details_json VARCHAR
);

CREATE TABLE IF NOT EXISTS ledger_events (
    run_id VARCHAR NOT NULL,
    seq INTEGER NOT NULL,
    ts VARCHAR NOT NULL,
    component VARCHAR NOT NULL,
    event_type VARCHAR NOT NULL,
    subject_ref VARCHAR NOT NULL,
    why VARCHAR,
    evidence_digest VARCHAR,
    prev_hash VARCHAR,
    entry_hash VARCHAR,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS remediation_actions (
    run_id VARCHAR NOT NULL,
    action_id VARCHAR NOT NULL,
    rank INTEGER NOT NULL,
    action_type VARCHAR NOT NULL,
    target_key VARCHAR NOT NULL,
    title VARCHAR NOT NULL,
    summary VARCHAR,
    finding_count INTEGER NOT NULL DEFAULT 0,
    asset_count INTEGER NOT NULL DEFAULT 0,
    kev_count INTEGER NOT NULL DEFAULT 0,
    p1_count INTEGER NOT NULL DEFAULT 0,
    p2_count INTEGER NOT NULL DEFAULT 0,
    pre_kev_count INTEGER NOT NULL DEFAULT 0,
    operational_risk_reduced DOUBLE NOT NULL DEFAULT 0.0,
    cumulative_risk_share DOUBLE NOT NULL DEFAULT 0.0,
    metadata_json VARCHAR DEFAULT '{}',
    PRIMARY KEY (run_id, action_id)
);

CREATE TABLE IF NOT EXISTS remediation_action_findings (
    run_id VARCHAR NOT NULL,
    action_id VARCHAR NOT NULL,
    finding_id VARCHAR NOT NULL,
    is_primary_action BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (run_id, action_id, finding_id)
);

CREATE TABLE IF NOT EXISTS remediation_handoffs (
    handoff_id VARCHAR NOT NULL,
    run_id VARCHAR NOT NULL,
    created_at_utc VARCHAR NOT NULL,
    schema_version VARCHAR NOT NULL,
    selector_json VARCHAR,
    action_ids_json VARCHAR,
    target_finding_ids_json VARCHAR,
    target_asset_ids_json VARCHAR,
    projected_findings_closed INTEGER NOT NULL DEFAULT 0,
    projected_risk_reduced DOUBLE NOT NULL DEFAULT 0.0,
    payload_sha256 VARCHAR NOT NULL,
    handoff_json VARCHAR NOT NULL,
    bundle_path VARCHAR,
    metadata_json VARCHAR DEFAULT '{}',
    PRIMARY KEY (run_id, handoff_id)
);

CREATE TABLE IF NOT EXISTS vex_statements (
    run_id VARCHAR NOT NULL,
    statement_id VARCHAR NOT NULL,
    source_format VARCHAR NOT NULL,
    document_id VARCHAR,
    document_sha256 VARCHAR NOT NULL,
    source_file VARCHAR,
    vuln_id VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    justification VARCHAR,
    impact_statement VARCHAR,
    action_statement VARCHAR,
    timestamp VARCHAR,
    product_purls_json VARCHAR DEFAULT '[]',
    product_refs_json VARCHAR DEFAULT '[]',
    asset_selectors_json VARCHAR DEFAULT '[]',
    author VARCHAR,
    valid_for_suppression BOOLEAN NOT NULL DEFAULT FALSE,
    validation_note VARCHAR,
    requires_subcomponent_purl BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (run_id, statement_id)
);

CREATE TABLE IF NOT EXISTS triage_runs (
    triage_id VARCHAR NOT NULL,
    run_id VARCHAR NOT NULL,
    handoff_id VARCHAR,
    created_at_utc VARCHAR NOT NULL,
    updated_at_utc VARCHAR NOT NULL,
    schema_version VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    verdict VARCHAR,
    selector_json VARCHAR,
    target_asset_ids_json VARCHAR NOT NULL,
    target_finding_ids_json VARCHAR NOT NULL,
    playbook_ids_json VARCHAR NOT NULL,
    routing_trace_json VARCHAR DEFAULT '{}',
    plan_sha256 VARCHAR NOT NULL,
    manifest_sha256 VARCHAR,
    plan_json VARCHAR NOT NULL,
    manifest_json VARCHAR,
    bundle_path VARCHAR,
    ioc_hit_count INTEGER NOT NULL DEFAULT 0,
    metadata_json VARCHAR DEFAULT '{}',
    PRIMARY KEY (run_id, triage_id)
);
