package store

const schemaSQL = `
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrolment_tokens (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	default_ring TEXT NOT NULL DEFAULT 'pilot',
	allow_auto_heal INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	uses_count INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	hostname TEXT NOT NULL,
	fqdn TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL,
	os_name TEXT NOT NULL,
	os_version TEXT NOT NULL,
	os_build TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT 'amd64',
	ip_address TEXT NOT NULL DEFAULT '',
	internet_facing INTEGER NOT NULL DEFAULT 0,
	criticality TEXT NOT NULL DEFAULT 'standard',
	rollout_ring TEXT NOT NULL DEFAULT 'pilot',
	auto_heal_opt_in INTEGER NOT NULL DEFAULT 0,
	auto_heal_permitted INTEGER NOT NULL DEFAULT 0,
	agent_version TEXT NOT NULL DEFAULT '1.0.0',
	agent_token_hash TEXT NOT NULL DEFAULT '',
	intune_device_id TEXT NOT NULL DEFAULT '',
	entra_device_id TEXT NOT NULL DEFAULT '',
	hardware_json TEXT NOT NULL DEFAULT '{}',
	posture_json TEXT NOT NULL DEFAULT '{}',
	local_admins_json TEXT NOT NULL DEFAULT '[]',
	benchmarks_json TEXT NOT NULL DEFAULT '[]',
	tags_json TEXT NOT NULL DEFAULT '[]',
	last_seen_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_agent_token ON devices(agent_token_hash);

CREATE TABLE IF NOT EXISTS device_software (
	id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	version TEXT NOT NULL,
	publisher TEXT NOT NULL DEFAULT '',
	winget_id TEXT NOT NULL DEFAULT '',
	install_source TEXT NOT NULL DEFAULT 'registry',
	cpe TEXT NOT NULL DEFAULT '',
	purl TEXT NOT NULL DEFAULT '',
	end_of_life INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_device_software_device ON device_software(device_id);

CREATE TABLE IF NOT EXISTS cve_advisories (
	cve_id TEXT PRIMARY KEY,
	title TEXT NOT NULL,
	description TEXT NOT NULL,
	product_key TEXT NOT NULL,
	affected_product TEXT NOT NULL,
	version_lt TEXT NOT NULL DEFAULT '',
	fixed_version TEXT NOT NULL DEFAULT '',
	winget_id TEXT NOT NULL DEFAULT '',
	os_family TEXT NOT NULL DEFAULT '',
	cvss_score REAL NOT NULL DEFAULT 0,
	severity TEXT NOT NULL DEFAULT 'medium',
	in_kev INTEGER NOT NULL DEFAULT 0,
	kev_due_date TEXT NOT NULL DEFAULT '',
	epss_score REAL NOT NULL DEFAULT 0,
	artex_exploited INTEGER NOT NULL DEFAULT 0,
	artex_context TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'bundled',
	published_at TEXT NOT NULL DEFAULT '',
	references_json TEXT NOT NULL DEFAULT '[]',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cve_affected (
	cve_id TEXT NOT NULL,
	product TEXT NOT NULL,
	version_from TEXT NOT NULL DEFAULT '',
	version_before TEXT NOT NULL DEFAULT '',
	version_through TEXT NOT NULL DEFAULT '',
	hotpatch TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL DEFAULT '',
	generation INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS distro_fixes (
	release TEXT NOT NULL,
	fixes BLOB NOT NULL,
	generation INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vuln_findings (
	id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	cve_id TEXT NOT NULL,
	software_name TEXT NOT NULL,
	installed_version TEXT NOT NULL,
	fixed_version TEXT NOT NULL DEFAULT '',
	winget_id TEXT NOT NULL DEFAULT '',
	cvss_score REAL NOT NULL DEFAULT 0,
	epss_score REAL NOT NULL DEFAULT 0,
	in_kev INTEGER NOT NULL DEFAULT 0,
	artex_exploited INTEGER NOT NULL DEFAULT 0,
	internet_exposed INTEGER NOT NULL DEFAULT 0,
	real_risk_score REAL NOT NULL DEFAULT 0,
	risk_tier TEXT NOT NULL DEFAULT 'medium',
	e8_strategy TEXT NOT NULL DEFAULT 'Patch Applications',
	sla_window_hours INTEGER NOT NULL DEFAULT 336,
	sla_due_at TEXT NOT NULL,
	sla_status TEXT NOT NULL DEFAULT 'within_sla',
	status TEXT NOT NULL DEFAULT 'open',
	remediation_hint TEXT NOT NULL DEFAULT '',
	first_detected_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(device_id, cve_id, software_name)
);
CREATE INDEX IF NOT EXISTS idx_vuln_findings_device ON vuln_findings(device_id);
CREATE INDEX IF NOT EXISTS idx_vuln_findings_risk ON vuln_findings(real_risk_score DESC);

CREATE TABLE IF NOT EXISTS maintenance_windows (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	timezone TEXT NOT NULL DEFAULT 'Australia/Sydney',
	days_json TEXT NOT NULL DEFAULT '["Tue","Thu","Sat"]',
	start_hour INTEGER NOT NULL DEFAULT 22,
	end_hour INTEGER NOT NULL DEFAULT 5,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heal_policies (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	action_type TEXT NOT NULL,
	package_id TEXT NOT NULL DEFAULT '',
	package_name TEXT NOT NULL DEFAULT '',
	target_version TEXT NOT NULL DEFAULT '',
	benchmark_fix_id TEXT NOT NULL DEFAULT '',
	target_rings_json TEXT NOT NULL DEFAULT '["canary","pilot","broad"]',
	maintenance_window_id TEXT NOT NULL DEFAULT '',
	failure_threshold_pct INTEGER NOT NULL DEFAULT 25,
	e8_control TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_by TEXT NOT NULL DEFAULT 'system',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heal_jobs (
	id TEXT PRIMARY KEY,
	title TEXT NOT NULL,
	action_type TEXT NOT NULL,
	package_id TEXT NOT NULL DEFAULT '',
	package_name TEXT NOT NULL DEFAULT '',
	target_version TEXT NOT NULL DEFAULT '',
	download_url TEXT NOT NULL DEFAULT '',
	expected_sha256 TEXT NOT NULL DEFAULT '',
	benchmark_fix_id TEXT NOT NULL DEFAULT '',
	cve_id TEXT NOT NULL DEFAULT '',
	current_ring TEXT NOT NULL DEFAULT 'canary',
	target_rings_json TEXT NOT NULL DEFAULT '["canary","pilot","broad"]',
	dry_run INTEGER NOT NULL DEFAULT 0,
	requires_approval INTEGER NOT NULL DEFAULT 1,
	approval_status TEXT NOT NULL DEFAULT 'pending',
	requested_by TEXT NOT NULL,
	approved_by TEXT NOT NULL DEFAULT '',
	approval_reason TEXT NOT NULL DEFAULT '',
	maintenance_window_id TEXT NOT NULL DEFAULT '',
	respect_maintenance_window INTEGER NOT NULL DEFAULT 1,
	failure_threshold_pct INTEGER NOT NULL DEFAULT 25,
	status TEXT NOT NULL DEFAULT 'pending_approval',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heal_tasks (
	id TEXT PRIMARY KEY,
	job_id TEXT NOT NULL REFERENCES heal_jobs(id) ON DELETE CASCADE,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	hostname TEXT NOT NULL,
	ring TEXT NOT NULL DEFAULT 'canary',
	action_type TEXT NOT NULL,
	command_preview TEXT NOT NULL,
	dry_run INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'pending_approval',
	manifest_json TEXT NOT NULL DEFAULT '',
	exit_code INTEGER NOT NULL DEFAULT 0,
	output TEXT NOT NULL DEFAULT '',
	error_message TEXT NOT NULL DEFAULT '',
	dispatched_at TEXT NOT NULL DEFAULT '',
	completed_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_heal_tasks_job ON heal_tasks(job_id);
CREATE INDEX IF NOT EXISTS idx_heal_tasks_device ON heal_tasks(device_id);

CREATE TABLE IF NOT EXISTS psa_configs (
	id TEXT PRIMARY KEY,
	provider TEXT NOT NULL,
	name TEXT NOT NULL,
	endpoint_url TEXT NOT NULL,
	project_key TEXT NOT NULL DEFAULT '',
	auth_header_name TEXT NOT NULL DEFAULT 'Authorization',
	auth_token_hint TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	auto_create_on_failure INTEGER NOT NULL DEFAULT 1,
	updated_at TEXT NOT NULL,
	auth_user TEXT NOT NULL DEFAULT '',
	auth_secret TEXT NOT NULL DEFAULT '',
	issue_type TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS psa_tickets (
	id TEXT PRIMARY KEY,
	provider TEXT NOT NULL,
	external_ref TEXT NOT NULL,
	heal_job_id TEXT NOT NULL DEFAULT '',
	heal_task_id TEXT NOT NULL DEFAULT '',
	device_id TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL,
	summary TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'open',
	delivery_status TEXT NOT NULL DEFAULT 'recorded',
	payload_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL,
	config_id TEXT NOT NULL DEFAULT '',
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scan_runs (
	id TEXT PRIMARY KEY,
	scan_type TEXT NOT NULL,
	target TEXT NOT NULL,
	collector_name TEXT NOT NULL DEFAULT 'numbat-server',
	status TEXT NOT NULL DEFAULT 'completed',
	started_at TEXT NOT NULL,
	completed_at TEXT NOT NULL,
	summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS scan_findings (
	id TEXT PRIMARY KEY,
	scan_run_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
	severity TEXT NOT NULL,
	category TEXT NOT NULL,
	title TEXT NOT NULL,
	description TEXT NOT NULL,
	evidence TEXT NOT NULL DEFAULT '',
	remediation TEXT NOT NULL DEFAULT '',
	host TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 0,
	protocol TEXT NOT NULL DEFAULT '',
	metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_run ON scan_findings(scan_run_id);

CREATE TABLE IF NOT EXISTS scan_schedules (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	scan_type TEXT NOT NULL,
	target TEXT NOT NULL,
	interval_hours INTEGER NOT NULL DEFAULT 24,
	enabled INTEGER NOT NULL DEFAULT 1,
	last_run_at TEXT NOT NULL DEFAULT '',
	next_run_at TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT 'system',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS m365_snapshots (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL,
	tenant_name TEXT NOT NULL,
	mode TEXT NOT NULL DEFAULT 'demo_fixture',
	synced_at TEXT NOT NULL,
	snapshot_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloud_snapshots (
	service TEXT PRIMARY KEY,
	synced_at TEXT NOT NULL,
	snapshot_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posture_snapshots (
	id TEXT PRIMARY KEY,
	label TEXT NOT NULL,
	recorded_at TEXT NOT NULL,
	zero_trust_score_pct INTEGER NOT NULL,
	open_findings INTEGER NOT NULL,
	kev_findings INTEGER NOT NULL,
	overdue_48h_sla INTEGER NOT NULL,
	essential_eight_ml TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vuln_exceptions (
	id TEXT PRIMARY KEY,
	cve_id TEXT NOT NULL,
	device_id TEXT NOT NULL DEFAULT '',
	software_name TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL,
	compensating_control TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vuln_exceptions_cve ON vuln_exceptions(cve_id);

CREATE TABLE IF NOT EXISTS attack_path_scans (
	id TEXT PRIMARY KEY,
	triggered_by TEXT NOT NULL,
	targets_json TEXT NOT NULL DEFAULT '[]',
	total_paths INTEGER NOT NULL DEFAULT 0,
	critical_paths INTEGER NOT NULL DEFAULT 0,
	high_paths INTEGER NOT NULL DEFAULT 0,
	choke_points_count INTEGER NOT NULL DEFAULT 0,
	exposure_score INTEGER NOT NULL DEFAULT 0,
	path_ids_json TEXT NOT NULL DEFAULT '[]',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attack_path_scans_created ON attack_path_scans(created_at DESC);

CREATE TABLE IF NOT EXISTS attack_path_profiles (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	external_target TEXT NOT NULL DEFAULT '',
	lan_cidr TEXT NOT NULL DEFAULT '',
	owasp_url TEXT NOT NULL DEFAULT '',
	skip_dns INTEGER NOT NULL DEFAULT 0,
	sync_m365 INTEGER NOT NULL DEFAULT 0,
	auto_run INTEGER NOT NULL DEFAULT 0,
	interval_hours INTEGER NOT NULL DEFAULT 24,
	last_run_at TEXT NOT NULL DEFAULT '',
	next_run_at TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT 'system',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_path_suppressions (
	id TEXT PRIMARY KEY,
	path_id TEXT NOT NULL,
	path_title TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL,
	compensating_control TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attack_path_suppressions_path ON attack_path_suppressions(path_id);

CREATE TABLE IF NOT EXISTS attack_path_assignments (
	path_id TEXT PRIMARY KEY,
	owner_email TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'investigating',
	due_at TEXT NOT NULL,
	notes TEXT NOT NULL DEFAULT '',
	updated_by TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS compliance_attestations (
	id TEXT PRIMARY KEY,
	control TEXT NOT NULL,
	outcome TEXT NOT NULL,
	statement TEXT NOT NULL,
	evidence_ref TEXT NOT NULL DEFAULT '',
	attested_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attestations_control ON compliance_attestations(control, created_at DESC);

CREATE TABLE IF NOT EXISTS essentials_ratings (
	id TEXT PRIMARY KEY,
	action TEXT NOT NULL,
	domain TEXT NOT NULL,
	rating TEXT NOT NULL,
	statements TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL,
	evidence_ref TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL,
	assessed_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_channels (
	id TEXT PRIMARY KEY,
	provider TEXT NOT NULL,
	name TEXT NOT NULL,
	endpoint_url TEXT NOT NULL,
	event_types_json TEXT NOT NULL DEFAULT '["*"]',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_events (
	id TEXT PRIMARY KEY,
	channel_id TEXT NOT NULL DEFAULT '',
	channel_name TEXT NOT NULL DEFAULT '',
	provider TEXT NOT NULL,
	event_type TEXT NOT NULL,
	severity TEXT NOT NULL,
	title TEXT NOT NULL,
	summary TEXT NOT NULL,
	delivery_status TEXT NOT NULL DEFAULT 'recorded_sovereign_queue',
	payload_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alert_events_created ON alert_events(created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
	seq INTEGER PRIMARY KEY,
	id TEXT NOT NULL UNIQUE,
	timestamp TEXT NOT NULL,
	actor_id TEXT NOT NULL,
	actor_email TEXT NOT NULL,
	actor_role TEXT NOT NULL,
	action TEXT NOT NULL,
	resource_type TEXT NOT NULL,
	resource_id TEXT NOT NULL,
	outcome TEXT NOT NULL,
	ip_address TEXT NOT NULL DEFAULT '',
	details_json TEXT NOT NULL DEFAULT '{}',
	prev_hash TEXT NOT NULL,
	entry_hash TEXT NOT NULL,
	hash_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	principal_id TEXT NOT NULL,
	email TEXT NOT NULL,
	display_name TEXT NOT NULL,
	role TEXT NOT NULL,
	ip_address TEXT NOT NULL,
	user_agent TEXT NOT NULL,
	created_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	ended INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_principal ON sessions(principal_id);

CREATE TABLE IF NOT EXISTS api_tokens (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	role TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	last_used_at TEXT NOT NULL DEFAULT '',
	revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_seals (
	seq INTEGER PRIMARY KEY,
	entry_hash TEXT NOT NULL,
	sealed_at TEXT NOT NULL,
	key_id TEXT NOT NULL,
	mac TEXT NOT NULL
);
`
