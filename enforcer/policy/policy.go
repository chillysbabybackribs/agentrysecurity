package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"agentedr/enforcer/types"
	"gopkg.in/yaml.v3"
)

type File struct {
	Policy Policy `yaml:"policy"`
}

type Policy struct {
	ID             string `yaml:"id"`
	Version        string `yaml:"version"`
	Description    string `yaml:"description"`
	DefaultVerdict string `yaml:"default_verdict"`
	AppliesTo      struct {
		AgentID string `yaml:"agent_id"`
	} `yaml:"applies_to"`
	Rules []Rule `yaml:"rules"`
}

type Rule struct {
	ID          string    `yaml:"id"`
	Description string    `yaml:"description"`
	EventTypes  []string  `yaml:"event_types"`
	Conditions  Condition `yaml:"conditions"`
	Verdict     string    `yaml:"verdict"`
	Tags        []string  `yaml:"tags"`
}

type Condition map[string]any

type Engine struct {
	policy   Policy
	policyID string
	hash     string
}

func LoadFile(path string) (*Engine, error) {
	return LoadFileWithExpectedHash(path, "")
}

func LoadFileWithExpectedHash(path, expectedSHA256 string) (*Engine, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	if expectedSHA256 != "" && !strings.EqualFold(expectedSHA256, hash) {
		return nil, fmt.Errorf("policy hash mismatch: expected %s got %s", expectedSHA256, hash)
	}

	var f File
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	if f.Policy.ID == "" {
		return nil, errors.New("policy id is required")
	}
	if f.Policy.DefaultVerdict == "" {
		return nil, errors.New("default_verdict is required")
	}

	return &Engine{
		policy:   f.Policy,
		policyID: f.Policy.ID,
		hash:     hash,
	}, nil
}

func (e *Engine) Evaluate(event *types.Event) types.Decision {
	for _, rule := range e.policy.Rules {
		if !eventTypeMatches(rule.EventTypes, event.EventType) {
			continue
		}
		ok, err := evaluateCondition(rule.Conditions, event)
		if err != nil || !ok {
			continue
		}
		return types.Decision{
			Verdict:     types.Verdict(rule.Verdict),
			RuleID:      rule.ID,
			RuleVersion: e.hash,
		}
	}

	return types.Decision{
		Verdict:     types.Verdict(e.policy.DefaultVerdict),
		RuleID:      "default",
		RuleVersion: e.hash,
	}
}

func (e *Engine) Hash() string {
	return e.hash
}

func (e *Engine) PolicyID() string {
	return e.policyID
}

func (e *Engine) DefaultVerdict() types.Verdict {
	return types.Verdict(e.policy.DefaultVerdict)
}

func eventTypeMatches(ruleEventTypes []string, eventType string) bool {
	for _, t := range ruleEventTypes {
		if t == eventType {
			return true
		}
	}
	return false
}

func evaluateCondition(cond Condition, event *types.Event) (bool, error) {
	if all, ok := cond["all"]; ok {
		nodes, ok := all.([]any)
		if !ok {
			return false, errors.New("all must be an array")
		}
		for _, n := range nodes {
			m, ok := toConditionMap(n)
			if !ok {
				return false, errors.New("all node must be object")
			}
			okVal, err := evaluateCondition(m, event)
			if err != nil || !okVal {
				return false, err
			}
		}
		return true, nil
	}

	if anyNode, ok := cond["any"]; ok {
		nodes, ok := anyNode.([]any)
		if !ok {
			return false, errors.New("any must be an array")
		}
		for _, n := range nodes {
			m, ok := toConditionMap(n)
			if !ok {
				return false, errors.New("any node must be object")
			}
			okVal, err := evaluateCondition(m, event)
			if err == nil && okVal {
				return true, nil
			}
		}
		return false, nil
	}

	if notNode, ok := cond["not"]; ok {
		m, ok := toConditionMap(notNode)
		if !ok {
			return false, errors.New("not node must be object")
		}
		okVal, err := evaluateCondition(m, event)
		return !okVal, err
	}

	field, _ := cond["field"].(string)
	op, _ := cond["op"].(string)
	value := cond["value"]
	if field == "" || op == "" {
		return false, errors.New("leaf condition missing field or op")
	}

	fieldVal, ok := getField(event, field)
	if !ok {
		return false, nil
	}
	return evaluateLeaf(op, fieldVal, value)
}

func evaluateLeaf(op string, fieldVal, expected any) (bool, error) {
	switch op {
	case "eq":
		return equals(fieldVal, expected), nil
	case "neq":
		return !equals(fieldVal, expected), nil
	case "in":
		return inOp(fieldVal, expected), nil
	case "not_in":
		return !inOp(fieldVal, expected), nil
	case "starts_with":
		return strings.HasPrefix(toString(fieldVal), toString(expected)), nil
	case "ends_with":
		return strings.HasSuffix(toString(fieldVal), toString(expected)), nil
	case "contains":
		return strings.Contains(toString(fieldVal), toString(expected)), nil
	case "regex":
		re, err := regexp.Compile(toString(expected))
		if err != nil {
			return false, err
		}
		return re.MatchString(toString(fieldVal)), nil
	case "is_true":
		v, ok := fieldVal.(bool)
		return ok && v, nil
	case "is_false":
		v, ok := fieldVal.(bool)
		return ok && !v, nil
	default:
		return false, fmt.Errorf("unsupported op: %s", op)
	}
}

func inOp(fieldVal, expected any) bool {
	expList, ok := toAnySlice(expected)
	if !ok {
		return false
	}
	fieldList, isList := toAnySlice(fieldVal)
	if isList {
		for _, fv := range fieldList {
			for _, ev := range expList {
				if equals(fv, ev) {
					return true
				}
			}
		}
		return false
	}
	for _, ev := range expList {
		if equals(fieldVal, ev) {
			return true
		}
	}
	return false
}

func equals(a, b any) bool {
	// YAML scalars come through as interface{}; normalize via JSON for stable compare.
	ab, err := json.Marshal(a)
	if err != nil {
		return reflect.DeepEqual(a, b)
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return reflect.DeepEqual(a, b)
	}
	return string(ab) == string(bb)
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func toAnySlice(v any) ([]any, bool) {
	switch x := v.(type) {
	case []any:
		return x, true
	case []string:
		out := make([]any, 0, len(x))
		for _, s := range x {
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func getField(event *types.Event, path string) (any, bool) {
	var curr any = map[string]any{
		"schema_version":    event.SchemaVersion,
		"event_id":          event.EventID,
		"event_type":        event.EventType,
		"timestamp_ns":      event.TimestampNS,
		"host_id":           event.HostID,
		"agent_id":          event.AgentID,
		"session_id":        event.SessionID,
		"seq_no":            event.SeqNo,
		"nonce":             event.Nonce,
		"attestation_token": event.AttestationToken,
		"action":            event.Action,
	}
	parts := strings.Split(path, ".")
	for _, p := range parts {
		base, idx, hasIdx := parseSegment(p)
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false
		}
		next, ok := m[base]
		if !ok {
			return nil, false
		}
		if hasIdx {
			items, ok := next.([]any)
			if !ok || idx < 0 || idx >= len(items) {
				return nil, false
			}
			next = items[idx]
		}
		curr = next
	}
	return curr, true
}

func parseSegment(seg string) (name string, idx int, hasIdx bool) {
	start := strings.Index(seg, "[")
	end := strings.Index(seg, "]")
	if start == -1 || end == -1 || end <= start+1 {
		return seg, 0, false
	}
	name = seg[:start]
	n, err := strconv.Atoi(seg[start+1 : end])
	if err != nil {
		return name, 0, false
	}
	return name, n, true
}

func toConditionMap(v any) (map[string]any, bool) {
	switch x := v.(type) {
	case map[string]any:
		return x, true
	case Condition:
		return x, true
	default:
		return nil, false
	}
}
