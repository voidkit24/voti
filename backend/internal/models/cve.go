package models

// CVEItem is an actively exploited vulnerability from the CISA KEV catalog.
type CVEItem struct {
	CVEID                      string `json:"cve_id"`
	Vendor                     string `json:"vendor"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerability_name"`
	DateAdded                  string `json:"date_added"`
	ShortDescription           string `json:"short_description"`
	RequiredAction             string `json:"required_action"`
	DueDate                    string `json:"due_date"`
	KnownRansomwareCampaignUse string `json:"known_ransomware_campaign_use"`
	Notes                      string `json:"notes"`
}
