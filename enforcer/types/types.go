package types

import "time"

type Verdict string

const (
	VerdictAllow     Verdict = "ALLOW"
	VerdictDeny      Verdict = "DENY"
	VerdictConfirm   Verdict = "CONFIRM"
	VerdictBlockHard Verdict = "BLOCK_HARD"
)

type Event struct {
	SchemaVersion    string         `json:"schema_version"`
	EventID          string         `json:"event_id"`
	EventType        string         `json:"event_type"`
	TimestampNS      int64          `json:"timestamp_ns"`
	HostID           string         `json:"host_id"`
	AgentID          string         `json:"agent_id"`
	SessionID        string         `json:"session_id"`
	SeqNo            int64          `json:"seq_no"`
	Nonce            string         `json:"nonce"`
	AttestationToken string         `json:"attestation_token"`
	Action           map[string]any `json:"action"`
}

func (e Event) Time() time.Time {
	return time.Unix(0, e.TimestampNS)
}

type Decision struct {
	Verdict     Verdict `json:"verdict"`
	RuleID      string  `json:"rule_id"`
	RuleVersion string  `json:"rule_version"`
	Reason      string  `json:"reason,omitempty"`
}
