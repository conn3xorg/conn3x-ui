package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// hookWindow is how far a signed request's timestamp may be from now.
const hookWindow = 5 * time.Minute

// hookMaxBody is the largest event a hook reads.
const hookMaxBody = 1 << 20

var (
	// deliveryID has no dot, the signature's separator, so text can't move
	// between the ID and the body and keep the same signature.
	deliveryID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	ruleName   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	labelName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	varName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
	// hostName is one host, with no glob or list, so an alert can't widen
	// the run past the host it names.
	hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	// jsonPath is object keys joined by dots. A key with a dot or any
	// other character can't be named, and a list element can't either: a
	// digit names an object key, never an index.
	jsonPath = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,15}$`)
)

// ruleForm reads an event rule from the form, or says what's wrong with it.
func ruleForm(r *http.Request, projectID int64) (store.EventRule, error) {
	e := store.EventRule{
		ProjectID: projectID,
		Name:      strings.TrimSpace(r.PostFormValue("name")),
		Alertname: strings.TrimSpace(r.PostFormValue("alertname")),
		Labels:    strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("labels"), "\r\n", "\n")),
		Mode:      r.PostFormValue("mode"),
		Payload:   r.PostFormValue("payload"),
		Signature: r.PostFormValue("signature"),
	}
	if !ruleName.MatchString(e.Name) {
		return e, errors.New("an event rule's name is 1 to 64 letters, digits, - and _")
	}
	// key is what names a value in the body: a label or, for JSON, a path.
	key, keyKind := labelName, "a Prometheus label name"
	switch e.Payload {
	case "", store.PayloadAlertmanager:
		e.Payload = store.PayloadAlertmanager
	case store.PayloadJSON:
		key, keyKind = jsonPath, "a dotted path of letters, digits, - and _"
		if e.Alertname != "" {
			return e, errors.New("a JSON rule has no alertname; match on a path instead")
		}
		if e.Labels == "" {
			return e, errors.New("a JSON rule needs at least one PATH=VALUE to match, so not every signed request starts a run")
		}
	default:
		return e, errors.New("pick the payload the rule reads")
	}
	switch e.Signature {
	case "", store.SignatureConn3x:
		e.Signature = store.SignatureConn3x
	case store.SignatureGitHub:
		// Alertmanager can't sign GitHub's way, and a rule takes one scheme.
		if e.Payload != store.PayloadJSON {
			return e, errors.New("only a JSON rule takes GitHub's signature")
		}
	default:
		return e, errors.New("pick the signature the rule takes")
	}
	if len(e.Alertname) > 200 {
		return e, errors.New("the alertname is longer than 200 characters")
	}
	for _, l := range strings.Split(e.Labels, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		k, _, ok := strings.Cut(l, "=")
		if !ok || !key.MatchString(strings.TrimSpace(k)) {
			return e, fmt.Errorf("%q isn't KEY=VALUE with %s", l, keyKind)
		}
	}
	e.LimitLabel = strings.TrimSpace(r.PostFormValue("limit_label"))
	if e.LimitLabel != "" && !key.MatchString(e.LimitLabel) {
		return e, fmt.Errorf("%q isn't %s", e.LimitLabel, keyKind)
	}
	e.Vars = strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("vars"), "\r\n", "\n"))
	for _, l := range strings.Split(e.Vars, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		v, label, ok := strings.Cut(l, "=")
		if !ok || !varName.MatchString(strings.TrimSpace(v)) || !key.MatchString(strings.TrimSpace(label)) {
			return e, fmt.Errorf("%q isn't VARIABLE=KEY with %s", l, keyKind)
		}
	}
	if (e.LimitLabel != "" || e.Vars != "") && e.Alertname == "" && e.Labels == "" {
		return e, errors.New("a rule that takes the host or variables from an alert needs an alertname or labels to match")
	}
	switch e.Mode {
	case store.ModeReport, store.ModeCorrect, store.ModeConverge:
	default:
		return e, errors.New("pick what a run the rule starts does about drift")
	}
	d, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("debounce")))
	if err != nil || d < 1 || d > 1440 {
		return e, errors.New("the debounce is 1 to 1440 minutes")
	}
	e.DebounceMinutes = d
	return e, nil
}

// createEventRule adds a rule to a project and shows its secret, once.
// A rule starts runs with nobody watching, so only a site admin makes one.
func (s *Server) createEventRule(w http.ResponseWriter, r *http.Request) {
	if !s.siteAdmin(w, r) {
		return
	}
	p, role, ok := s.allowed(w, r, id(r), store.RoleAdmin)
	if !ok {
		return
	}
	e, err := ruleForm(r, p.ID)
	var secret []byte
	if err == nil {
		e, secret, err = s.Store.CreateEventRule(r.Context(), e)
	}
	if err != nil {
		s.projectPage(w, r, p, p, role, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r.Context(), sess(r).user, p, "event rule create", fmt.Sprintf("%s, %s, %s-signed, mode %s, debounce %d minutes", e.Name, e.Payload, e.Signature, e.Mode, e.DebounceMinutes))
	s.projectPageWith(w, r, p, p, role, http.StatusOK, "", map[string]any{"NewRule": map[string]any{
		"Rule": e, "Secret": hex.EncodeToString(secret), "Path": fmt.Sprintf("/hooks/%d", e.ID),
	}})
}

// deleteEventRule removes a project's rule.
func (s *Server) deleteEventRule(w http.ResponseWriter, r *http.Request) {
	if !s.siteAdmin(w, r) {
		return
	}
	p, _, ok := s.allowed(w, r, id(r), store.RoleAdmin)
	if !ok {
		return
	}
	ruleID, _ := strconv.ParseInt(r.PathValue("rule"), 10, 64)
	name, err := s.Store.DeleteEventRule(r.Context(), p.ID, ruleID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.audit(r.Context(), sess(r).user, p, "event rule delete", name)
	http.Redirect(w, r, fmt.Sprintf("/projects/%d", p.ID), http.StatusSeeOther)
}

// hookAuthorized says whether a request carries the rule's secret: a
// bearer token, as Alertmanager sends, or an HMAC-SHA256 signature over
// the timestamp, the delivery ID and the body, as a webhook sender can.
// The ID is signed so a captured request can't be sent again under a new
// one.
func hookAuthorized(r *http.Request, body, secret []byte, now time.Time) (signed bool, ok bool) {
	want := hex.EncodeToString(secret)
	if tok, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); found {
		return false, hmac.Equal([]byte(strings.TrimSpace(tok)), []byte(want))
	}
	sig, found := strings.CutPrefix(r.Header.Get("X-Conn3x-Signature"), "sha256=")
	ts := r.Header.Get("X-Conn3x-Timestamp")
	if !found || ts == "" || !deliveryID.MatchString(r.Header.Get("X-Conn3x-Delivery")) {
		return true, false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return true, false
	}
	if d := now.Sub(time.Unix(sec, 0)); d > hookWindow || d < -hookWindow {
		return true, false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "." + r.Header.Get("X-Conn3x-Delivery") + "."))
	mac.Write(body)
	return true, hmac.Equal([]byte(sig), []byte(hex.EncodeToString(mac.Sum(nil))))
}

// githubAuthorized says whether a request carries GitHub's signature with
// key: X-Hub-Signature-256, "sha256=" and the hex HMAC-SHA256 of the body
// alone, and an X-GitHub-Delivery ID for the replay check. Neither the ID
// nor a time is signed, so the caller refuses a body it has seen too.
func githubAuthorized(h http.Header, body, key []byte) bool {
	sig, found := strings.CutPrefix(h.Get("X-Hub-Signature-256"), "sha256=")
	if !found || !deliveryID.MatchString(h.Get("X-GitHub-Delivery")) {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// alertmanager is the part of Alertmanager's webhook payload a rule reads.
type alertmanager struct {
	Alerts []struct {
		Status string            `json:"status"`
		Labels map[string]string `json:"labels"`
	} `json:"alerts"`
}

// matchingAlerts returns the labels of each firing alert in an
// Alertmanager payload that has the rule's alertname and labels, and says
// whether the event is one the rule runs for: with no alertname or labels,
// any event, with no alerts to read.
func matchingAlerts(e store.EventRule, body []byte) ([]map[string]string, bool) {
	if e.Payload == store.PayloadJSON {
		return matchingJSON(e, body)
	}
	pairs := e.LabelPairs()
	if e.Alertname == "" && len(pairs) == 0 {
		return nil, true
	}
	var am alertmanager
	if json.Unmarshal(body, &am) != nil {
		return nil, false
	}
	var out []map[string]string
	for _, a := range am.Alerts {
		if a.Status != "firing" || (e.Alertname != "" && a.Labels["alertname"] != e.Alertname) {
			continue
		}
		all := true
		for _, kv := range pairs {
			if a.Labels[kv[0]] != kv[1] {
				all = false
				break
			}
		}
		if all {
			out = append(out, a.Labels)
		}
	}
	return out, len(out) > 0
}

// matchingJSON says whether a JSON body has every PATH=VALUE of the rule,
// and returns it as one "alert" whose labels are the paths the rule's host
// and variables read, so eventInput checks them as it checks labels. Only
// a string, number or bool has a value: a number as written in the body,
// a bool as true or false. A missing path, null, an object or a list has
// none, so it never matches and reads as empty.
func matchingJSON(e store.EventRule, body []byte) ([]map[string]string, bool) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var doc any
	if d.Decode(&doc) != nil {
		return nil, false
	}
	for _, kv := range e.LabelPairs() {
		if v, ok := jsonValue(doc, kv[0]); !ok || v != kv[1] {
			return nil, false
		}
	}
	labels := map[string]string{}
	for _, path := range append([]string{e.LimitLabel}, varPaths(e)...) {
		labels[path], _ = jsonValue(doc, path)
	}
	return []map[string]string{labels}, true
}

func varPaths(e store.EventRule) []string {
	var out []string
	for _, kv := range e.VarPairs() {
		out = append(out, kv[1])
	}
	return out
}

// jsonValue reads the string, number or bool at a dotted path. Nothing is
// evaluated: each part is an object key.
func jsonValue(doc any, path string) (string, bool) {
	for k := range strings.SplitSeq(path, ".") {
		m, ok := doc.(map[string]any)
		if !ok {
			return "", false
		}
		if doc, ok = m[k]; !ok {
			return "", false
		}
	}
	switch v := doc.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	}
	return "", false
}

// eventInput is what a run takes from the alerts that matched: the hosts
// in the rule's limit label, joined for -limit as "=" terms, so each is
// that host by its exact name and never a group, and its variables. Each
// limit value is one host name, a port after it dropped, and the alerts
// must agree on each variable. It says why when they don't.
func eventInput(e store.EventRule, alerts []map[string]string) (store.EventInput, string) {
	var in store.EventInput
	src := "label"
	if e.Payload == store.PayloadJSON {
		src = "path"
	}
	if e.LimitLabel != "" {
		seen := map[string]bool{}
		var hosts []string
		for _, a := range alerts {
			h := a[e.LimitLabel]
			if i := strings.LastIndex(h, ":"); i > 0 {
				if _, err := strconv.Atoi(h[i+1:]); err == nil {
					h = h[:i]
				}
			}
			// "all" is every host to -limit.
			if !hostName.MatchString(h) || strings.EqualFold(h, "all") {
				return in, fmt.Sprintf("%s %s is %q, which isn't one host name", src, e.LimitLabel, a[e.LimitLabel])
			}
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, "="+h)
			}
		}
		in.Limit = strings.Join(hosts, ",")
	}
	for _, kv := range e.VarPairs() {
		v := alerts[0][kv[1]]
		for _, a := range alerts[1:] {
			if a[kv[1]] != v {
				return in, fmt.Sprintf("the alerts disagree on label %s, which sets %s", kv[1], kv[0])
			}
		}
		if v == "" || len(v) > 1024 || strings.ContainsFunc(v, unicode.IsControl) {
			return in, fmt.Sprintf("%s %s, which sets %s, is empty, longer than 1024 characters or has a control character", src, kv[1], kv[0])
		}
		in.Env = append(in.Env, "TF_VAR_"+kv[0]+"="+v)
	}
	return in, ""
}

// hookReply writes a hook's JSON answer.
func hookReply(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// hook takes an event for a rule and starts a drift check when it's
// signed, new, matches and isn't inside the rule's debounce. It needs no
// session: the rule's secret is the sign-in.
func (s *Server) hook(w http.ResponseWriter, r *http.Request) {
	// counted is the rule the request is counted under, once it's known to
	// exist, and result how it ended.
	var counted int64
	result := "refused"
	defer func() { s.events.add(counted, result) }()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, hookMaxBody))
	if err != nil {
		hookReply(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "the event is over 1 MiB"})
		return
	}
	ruleID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rule, secret, err := s.Store.EventRule(r.Context(), ruleID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Printf("hook %d: %v", ruleID, err)
	}
	signed, ok := false, false
	// deliveries are what the replay check records: the delivery ID and,
	// for GitHub, whose ID isn't signed, the body's hash.
	var deliveries []string
	if err == nil {
		counted = rule.ID
		// The rule's scheme alone decides; a request that fails it is
		// never tried against the other.
		if rule.Signature == store.SignatureGitHub {
			// GitHub keys the HMAC with the secret as typed in, the hex
			// the UI showed.
			key := []byte(hex.EncodeToString(secret))
			signed, ok = true, githubAuthorized(r.Header, body, key)
			clear(key)
			sum := sha256.Sum256(body)
			// ":" can't be in a delivery ID, so the two never collide.
			deliveries = []string{r.Header.Get("X-GitHub-Delivery"), "sha256:" + hex.EncodeToString(sum[:])}
		} else {
			signed, ok = hookAuthorized(r, body, secret, time.Now())
			if signed {
				deliveries = []string{r.Header.Get("X-Conn3x-Delivery")}
			}
		}
		clear(secret)
	}
	// An unknown rule and a wrong secret look the same from outside.
	if !ok {
		hookReply(w, http.StatusUnauthorized, map[string]any{"error": "not signed with this rule's secret, or the timestamp is more than 5 minutes off"})
		return
	}
	// A bearer token has nothing tying it to the body, so a JSON rule,
	// whose body picks hosts and values, takes signed requests only.
	if !signed && rule.Payload == store.PayloadJSON {
		hookReply(w, http.StatusUnauthorized, map[string]any{"error": "a JSON rule takes signed requests only, not a bearer token"})
		return
	}
	for _, d := range deliveries {
		fresh, err := s.Store.SeeDelivery(r.Context(), rule.ID, d)
		if err != nil {
			result = "error"
			s.fail(w, err)
			return
		}
		if !fresh {
			hookReply(w, http.StatusConflict, map[string]any{"error": "this delivery ID, or this body, has been seen already"})
			return
		}
	}
	alerts, matched := matchingAlerts(rule, body)
	if !matched {
		result = "no_match"
		hookReply(w, http.StatusAccepted, map[string]any{"result": "no match"})
		return
	}
	in, why := eventInput(rule, alerts)
	if why != "" {
		hookReply(w, http.StatusUnprocessableEntity, map[string]any{"error": why})
		return
	}
	started, err := s.Store.ClaimEventRun(r.Context(), rule.ID)
	if err != nil {
		result = "error"
		s.fail(w, err)
		return
	}
	if !started {
		result = "folded"
		hookReply(w, http.StatusAccepted, map[string]any{"result": "folded", "detail": fmt.Sprintf("this rule started a run less than %d minutes ago", rule.DebounceMinutes)})
		return
	}
	result = "error"
	p, err := s.Store.Project(r.Context(), rule.ProjectID)
	if err != nil {
		s.fail(w, err)
		return
	}
	runID, err := s.Runner.StartEvent(r.Context(), p, rule, string(body), in)
	if err != nil {
		s.fail(w, err)
		return
	}
	result = "started"
	detail := fmt.Sprintf("drift check %d, mode %s", runID, rule.Mode)
	if in.Limit != "" {
		detail += ", limited to " + in.Limit
	}
	s.audit(r.Context(), store.User{Name: "event rule " + rule.Name}, p, "event run", detail)
	hookReply(w, http.StatusAccepted, map[string]any{"result": "started", "run": runID})
}
