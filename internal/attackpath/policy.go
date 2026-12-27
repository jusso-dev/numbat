package attackpath

// Policy controls optional heuristic detectors and risk-weighting parameters in Numbat's Attack Path engine.
type Policy struct {
	IncludeLAPSReusePaths           bool `json:"include_laps_reuse_paths"`
	IncludeEOLPaths                 bool `json:"include_eol_paths"`
	IncludeSPNPaths                 bool `json:"include_spn_paths"`
	IncludeOSPatchSLAPaths          bool `json:"include_os_patch_sla_paths"`
	IncludeTLSWebPaths              bool `json:"include_tls_web_paths"`
	IncludeHardwareStalePaths       bool `json:"include_hardware_stale_paths"`
	IncludeLANDBPaths               bool `json:"include_lan_db_paths"`
	IncludeAdminSprawlPaths         bool `json:"include_admin_sprawl_paths"`
	IncludeShadowLANPaths           bool `json:"include_shadow_lan_paths"`
	IncludeIntuneDriftPaths         bool `json:"include_intune_drift_paths"`
	IncludeAitMMFAPaths             bool `json:"include_aitm_mfa_paths"`
	IncludeRansomwareBlindSpotPaths bool `json:"include_ransomware_blindspot_paths"`
	CrownJewelTagBonus              int  `json:"crown_jewel_tag_bonus"`
	MinRiskAlertThreshold           int  `json:"min_risk_alert_threshold"`
}

// DefaultPolicy returns the recommended sovereign Microsoft enterprise detection baseline.
func DefaultPolicy() Policy {
	return Policy{
		IncludeLAPSReusePaths:           true,
		IncludeEOLPaths:                 true,
		IncludeSPNPaths:                 true,
		IncludeOSPatchSLAPaths:          true,
		IncludeTLSWebPaths:              true,
		IncludeHardwareStalePaths:       true,
		IncludeLANDBPaths:               true,
		IncludeAdminSprawlPaths:         true,
		IncludeShadowLANPaths:           true,
		IncludeIntuneDriftPaths:         true,
		IncludeAitMMFAPaths:             true,
		IncludeRansomwareBlindSpotPaths: true,
		CrownJewelTagBonus:              4,
		MinRiskAlertThreshold:           85,
	}
}

// NormalizePolicy clamps numeric weights to safe deterministic bounds and applies defaults when nil.
func NormalizePolicy(p *Policy) Policy {
	if p == nil {
		return DefaultPolicy()
	}
	out := *p
	if out.CrownJewelTagBonus < 0 {
		out.CrownJewelTagBonus = 0
	}
	if out.CrownJewelTagBonus > 10 {
		out.CrownJewelTagBonus = 10
	}
	if out.MinRiskAlertThreshold < 50 || out.MinRiskAlertThreshold > 99 {
		out.MinRiskAlertThreshold = 85
	}
	return out
}
