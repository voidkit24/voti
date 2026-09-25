package triage

import (
	"math"

	"voti-engine/internal/models"
)

// Base match weights per feed (M3 §3.2). Weaker evidence from the same feed
// (offline infrastructure, low reporter confidence) scores lower.
const (
	weightKEV              = 90
	weightFeodoActive      = 80
	weightFeodoInactive    = 65
	weightThreatFoxHigh    = 75
	weightThreatFoxLow     = 55
	weightURLhausActive    = 70
	weightURLhausInactive  = 55
	weightOTXPulses        = 60
	multiFeedBonus         = 15
	highConfidenceMinimum  = 75
	maliciousThreshold     = 75
	suspiciousThreshold    = 40
	defaultFeedWeight      = 50
	activeFeodoConfidence  = 90
	activeURLhausThreshold = 90
)

// Evidence is everything the scorer considers for one IOC.
type Evidence struct {
	// Matches are local feed records for the IOC.
	Matches []*models.Indicator
	// OTXPulses is the live OTX pulse count (0 if unavailable).
	OTXPulses int
	// Abuse is AbuseIPDB data; only Live data affects the score.
	Abuse *models.AbuseIPDBInfo
}

// MatchWeight is the base score a single feed record contributes.
func MatchWeight(ind *models.Indicator) int {
	switch ind.Source {
	case models.SourceCISAKEV:
		return weightKEV
	case models.SourceFeodo:
		if ind.Confidence >= activeFeodoConfidence {
			return weightFeodoActive
		}
		return weightFeodoInactive
	case models.SourceThreatFox:
		if ind.Confidence >= highConfidenceMinimum {
			return weightThreatFoxHigh
		}
		return weightThreatFoxLow
	case models.SourceURLhaus:
		if ind.Confidence >= activeURLhausThreshold {
			return weightURLhausActive
		}
		return weightURLhausInactive
	}
	return defaultFeedWeight
}

// Score computes the composite score S ∈ [0, 100] and verdict:
//
//  1. S = the strongest single feed match weight;
//  2. +15 when two or more distinct feeds list the IOC (capped at 100);
//  3. live AbuseIPDB data with reports is averaged in: S = (S + abuse) / 2,
//     or S = abuse when no feed lists the IOC.
//
// No feed match and no abuse reports yields UNKNOWN with score 0.
func Score(ev Evidence) (int, string) {
	best := 0
	feeds := map[models.Source]bool{}
	for _, m := range ev.Matches {
		best = max(best, MatchWeight(m))
		feeds[m.Source] = true
	}
	if ev.OTXPulses > 0 {
		best = max(best, weightOTXPulses)
		feeds[models.SourceOTX] = true
	}
	score := best
	if len(feeds) >= 2 {
		score = min(score+multiFeedBonus, 100)
	}

	abuseReported := ev.Abuse != nil && ev.Abuse.Live && ev.Abuse.TotalReports > 0
	if abuseReported {
		a := min(max(ev.Abuse.AbuseConfidenceScore, 0), 100)
		if len(feeds) == 0 {
			score = a
		} else {
			score = int(math.Round(float64(score+a) / 2))
		}
	}

	if len(feeds) == 0 && !abuseReported {
		return 0, models.VerdictUnknown
	}
	return score, VerdictFor(score)
}

// VerdictFor maps a score to its verdict band.
func VerdictFor(score int) string {
	switch {
	case score >= maliciousThreshold:
		return models.VerdictMalicious
	case score >= suspiciousThreshold:
		return models.VerdictSuspicious
	default:
		return models.VerdictSafe
	}
}
