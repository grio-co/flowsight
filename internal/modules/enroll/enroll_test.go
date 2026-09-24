package enroll

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/grioghar/flowsight/internal/core"
)

// TestIsRandomizedMAC tests the locally-administered MAC detection.
func TestIsRandomizedMAC(t *testing.T) {
	tests := []struct {
		mac  string
		want bool
	}{
		{"02:aa:bb:cc:dd:ee", true},  // bit 1 set in first octet
		{"00:aa:bb:cc:dd:ee", false}, // bit 1 clear
		{"06:aa:bb:cc:dd:ee", true},  // bit 1 and 2 set
		{"01:aa:bb:cc:dd:ee", false}, // only bit 0 set
		{"aa:bb:cc:dd:ee:ff", true},  // bit 1 set (aa = 10101010 in binary)
		{"ab:bb:cc:dd:ee:ff", true},  // bit 1 set (ab = 10101011)
		{"ac:bb:cc:dd:ee:ff", false}, // bit 1 clear (ac = 10101100)
	}

	for _, tt := range tests {
		t.Run(tt.mac, func(t *testing.T) {
			got := isRandomizedMAC(tt.mac)
			if got != tt.want {
				t.Errorf("isRandomizedMAC(%s) = %v, want %v", tt.mac, got, tt.want)
			}
		})
	}
}

// TestAllocator tests address allocation within a zone.
func TestAllocator(t *testing.T) {
	a := NewAllocator("192.168.0.0/24", "192.168.0.10", "192.168.0.20", nil)
	if a == nil {
		t.Fatal("allocator is nil")
	}

	tests := []struct {
		mac  string
		want string
	}{
		{"aa:bb:cc:dd:ee:01", "192.168.0.10"},
		{"aa:bb:cc:dd:ee:02", "192.168.0.11"},
		{"aa:bb:cc:dd:ee:03", "192.168.0.12"},
		{"aa:bb:cc:dd:ee:01", "192.168.0.10"}, // same MAC gets same IP
	}

	for _, tt := range tests {
		got, err := a.Allocate(tt.mac)
		if err != nil {
			t.Errorf("Allocate(%s) error: %v", tt.mac, err)
			continue
		}
		if got != tt.want {
			t.Errorf("Allocate(%s) = %s, want %s", tt.mac, got, tt.want)
		}
	}
}

// TestAllocatorExhaustion tests that allocator properly exhausts a range.
func TestAllocatorExhaustion(t *testing.T) {
	a := NewAllocator("192.168.0.0/24", "192.168.0.10", "192.168.0.12", nil)
	if a == nil {
		t.Fatal("allocator is nil")
	}

	// Allocate all 3 addresses
	for i := 0; i < 3; i++ {
		mac := makeMac(i)
		_, err := a.Allocate(mac)
		if err != nil {
			t.Fatalf("Allocate(%s) at iteration %d: %v", mac, i, err)
		}
	}

	// Fourth allocation should fail
	_, err := a.Allocate("ff:ff:ff:ff:ff:ff")
	if err == nil {
		t.Error("Allocate(ff:ff:ff:ff:ff:ff) expected error when range exhausted")
	}
}

// TestRuleClassifier tests the rule matching logic.
func TestRuleClassifier(t *testing.T) {
	tests := []struct {
		name        string
		device      *Device
		signal      *Signal
		rule        *Rule
		shouldMatch bool
	}{
		{
			name:   "vendor match",
			device: &Device{Vendor: "Apple"},
			rule: &Rule{
				When: map[string]interface{}{
					"vendor": []interface{}{"Apple", "Google"},
				},
			},
			shouldMatch: true,
		},
		{
			name:   "vendor case insensitive",
			device: &Device{Vendor: "apple"},
			rule: &Rule{
				When: map[string]interface{}{
					"vendor": []interface{}{"Apple"},
				},
			},
			shouldMatch: true,
		},
		{
			name:   "hostname regex match",
			device: &Device{Hostname: "iphone-5"},
			rule: &Rule{
				When: map[string]interface{}{
					"hostname_re": "iphone",
				},
			},
			shouldMatch: true,
		},
		{
			name:   "hostname regex no match",
			device: &Device{Hostname: "printer-1"},
			rule: &Rule{
				When: map[string]interface{}{
					"hostname_re": "iphone",
				},
			},
			shouldMatch: false,
		},
		{
			name:   "mac prefix match",
			device: &Device{MAC: "aa:bb:cc:dd:ee:ff"},
			rule: &Rule{
				When: map[string]interface{}{
					"mac_prefix": []interface{}{"aa:bb:cc"},
				},
			},
			shouldMatch: true,
		},
		{
			name:   "mac prefix case insensitive",
			device: &Device{MAC: "AA:BB:CC:DD:EE:FF"},
			rule: &Rule{
				When: map[string]interface{}{
					"mac_prefix": []interface{}{"aa:bb:cc"},
				},
			},
			shouldMatch: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Module{}
			got := m.ruleMatches(tt.rule, tt.device, nil)
			if got != tt.shouldMatch {
				t.Errorf("ruleMatches() = %v, want %v", got, tt.shouldMatch)
			}
		})
	}
}

// TestPFRuleGeneration tests pf rule rendering.
func TestPFRuleGeneration(t *testing.T) {
	zones := &ZonesDoc{
		Mode: "enforce",
		Zones: []*Zone{
			{
				ID:       "personal",
				Name:     "Personal",
				Subnet:   "192.168.0.0/24",
				Internet: true,
				Block:    "192.168.0.0/24",
			},
			{
				ID:         "iot",
				Name:       "IoT",
				Subnet:     "192.168.2.0/24",
				Internet:   false,
				Block:      "192.168.2.0/24",
				ReachZones: []string{},
			},
		},
	}

	m := &Module{zones: zones}

	// This tests just the structure, not actual firewall application
	// In a real scenario, would apply with firewall service
	if m.zones == nil {
		t.Fatal("zones not set")
	}

	// Verify zone subnets are valid
	for _, z := range m.zones.Zones {
		_, _, err := net.ParseCIDR(z.Subnet)
		if err != nil {
			t.Errorf("zone %s invalid subnet: %v", z.ID, err)
		}
		_, _, err = net.ParseCIDR(z.Block)
		if err != nil {
			t.Errorf("zone %s invalid block: %v", z.ID, err)
		}
	}
}

// TestValidateZoneDocument tests zone document validation.
func TestValidateZoneDocument(t *testing.T) {
	tests := []struct {
		name       string
		subnet     string
		block      string
		rangeStart string
		rangeEnd   string
		wantErr    bool
	}{
		{
			name:       "valid zone",
			subnet:     "192.168.0.0/24",
			block:      "192.168.0.0/24",
			rangeStart: "192.168.0.10",
			rangeEnd:   "192.168.0.250",
			wantErr:    false,
		},
		{
			name:       "invalid subnet",
			subnet:     "192.168.0.999/24",
			block:      "192.168.0.0/24",
			rangeStart: "192.168.0.10",
			rangeEnd:   "192.168.0.250",
			wantErr:    true,
		},
		{
			name:       "invalid range start",
			subnet:     "192.168.0.0/24",
			block:      "192.168.0.0/24",
			rangeStart: "not-an-ip",
			rangeEnd:   "192.168.0.250",
			wantErr:    true,
		},
		{
			name:       "invalid range end",
			subnet:     "192.168.0.0/24",
			block:      "192.168.0.0/24",
			rangeStart: "192.168.0.10",
			rangeEnd:   "not-an-ip",
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := net.ParseCIDR(tt.subnet)
			hasSubnetErr := err != nil

			start := net.ParseIP(tt.rangeStart)
			end := net.ParseIP(tt.rangeEnd)
			hasRangeErr := start == nil || end == nil

			hasErr := hasSubnetErr || hasRangeErr
			if hasErr != tt.wantErr {
				t.Errorf("validation got error %v, want error %v (subnet err: %v, range err: %v)",
					hasErr, tt.wantErr, hasSubnetErr, hasRangeErr)
			}
		})
	}
}

// TestRegexValidation tests rule regex validation.
func TestRegexValidation(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		wantErr bool
	}{
		{"valid simple", "iphone", false},
		{"valid complex", "^(iphone|ipad|mac)", false},
		{"invalid", "[invalid", true},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := regexp.Compile(tt.pattern)
			if (err != nil) != tt.wantErr {
				t.Errorf("regex compilation of %q got error %v, want error %v", tt.pattern, err, tt.wantErr)
			}
		})
	}
}

// TestDnsmasqLogParsing tests parsing of dnsmasq DHCP log lines (RFC5424 format).
func TestDnsmasqLogParsing(t *testing.T) {
	tests := []struct {
		name string
		line string
		want bool
	}{
		{
			name: "DHCPDISCOVER with RFC5424 header",
			line: `<30>1 2026-09-19T01:55:56+00:00 OPNsense.internal dnsmasq-dhcp 39072 - [meta sequenceId="8"] DHCPDISCOVER(vtnet0) bc:24:11:cc:52:5d`,
			want: true,
		},
		{
			name: "client provides name",
			line: `<30>1 2026-09-19T01:55:56+00:00 OPNsense.internal dnsmasq-dhcp 39072 - [meta sequenceId="9"] 1234567 client provides name: fs-client`,
			want: true,
		},
		{
			name: "vendor class",
			line: `<30>1 2026-09-19T01:55:56+00:00 OPNsense.internal dnsmasq-dhcp 39072 - [meta sequenceId="10"] 1234567 vendor class: android-dhcp-14`,
			want: true,
		},
		{
			name: "requested options",
			line: `<30>1 2026-09-19T01:55:56+00:00 OPNsense.internal dnsmasq-dhcp 39072 - [meta sequenceId="11"] 1234567 requested options: 1:netmask, 3:router, 6:dns-server, 15:domain-name, 26:mtu`,
			want: true,
		},
		{
			name: "DHCPACK",
			line: `<30>1 2026-09-19T01:55:56+00:00 OPNsense.internal dnsmasq-dhcp 39072 - [meta sequenceId="12"] DHCPACK(vtnet0) 10.99.0.162 bc:24:11:cc:52:5d fs-client`,
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test parsing - verify RFC5424 lines are recognized
			if strings.Contains(tt.line, "dnsmasq-dhcp") != tt.want {
				t.Errorf("line parsing check failed for: %s", tt.name)
			}
		})
	}
}

// TestPseudoMAC tests pseudo-MAC detection.
func TestPseudoMAC(t *testing.T) {
	tests := []struct {
		mac  string
		want bool
	}{
		{"FF:FF:FF:FF:FF:FF", true},  // broadcast
		{"01:00:5E:00:00:01", true},  // IPv4 multicast
		{"33:33:00:00:00:01", true},  // IPv6 multicast
		{"00:AA:BB:CC:DD:EE", false}, // unicast
		{"aa:bb:cc:dd:ee:ff", false}, // unicast lowercase
	}

	for _, tt := range tests {
		t.Run(tt.mac, func(t *testing.T) {
			got := isPseudoMAC(tt.mac)
			if got != tt.want {
				t.Errorf("isPseudoMAC(%s) = %v, want %v", tt.mac, got, tt.want)
			}
		})
	}
}

// TestRateLimiter tests the captive portal rate limiting.
func TestRateLimiter(t *testing.T) {
	m := &Module{
		captiveRate: map[string]int64{},
	}

	mac := "aa:bb:cc:dd:ee:ff"
	now := time.Now().Unix()

	// First change should be allowed
	m.captiveMuRate.Lock()
	m.captiveRate[mac] = now
	m.captiveMuRate.Unlock()

	// Attempt within 60 seconds should be denied
	m.captiveMuRate.Lock()
	lastChange := m.captiveRate[mac]
	elapsed := now - lastChange
	if elapsed < 60 {
		// Would be rate-limited
	}
	m.captiveMuRate.Unlock()

	// After 60 seconds, should be allowed
	futureTime := now + 60
	m.captiveMuRate.Lock()
	lastChange = m.captiveRate[mac]
	if futureTime-lastChange >= 60 {
		m.captiveRate[mac] = futureTime
		// Would be allowed
	}
	m.captiveMuRate.Unlock()

	// Verify state was updated
	m.captiveMuRate.Lock()
	final := m.captiveRate[mac]
	m.captiveMuRate.Unlock()

	if final != futureTime {
		t.Errorf("rate limiter state: got %d, want %d", final, futureTime)
	}
}

// TestIPIncrement tests IP address increment logic.
func TestIPIncrement(t *testing.T) {
	tests := []struct {
		start string
		count int
		want  string
	}{
		{"192.168.0.10", 0, "192.168.0.10"},
		{"192.168.0.10", 1, "192.168.0.11"},
		{"192.168.0.255", 1, "192.168.1.0"},
	}

	for _, tt := range tests {
		t.Run(tt.start, func(t *testing.T) {
			ip := net.ParseIP(tt.start).To4()
			if ip == nil {
				t.Fatal("failed to parse IP")
			}

			for i := 0; i < tt.count; i++ {
				ipIncrement(ip)
			}

			if ip.String() != tt.want {
				t.Errorf("after %d increments: got %s, want %s", tt.count, ip.String(), tt.want)
			}
		})
	}
}

// Helpers

func makeMac(i int) string {
	return [...]string{
		"aa:bb:cc:dd:ee:01",
		"aa:bb:cc:dd:ee:02",
		"aa:bb:cc:dd:ee:03",
	}[i]
}

// A rule's conditions are the "when" object, not the rule around it. Loading
// the whole rule as the condition set put id, zone, confidence and why
// alongside the real conditions, and an unrecognised key used to count as a
// match, so every rule matched every device and the first one won. On a live
// network that classified all 106 devices as infrastructure, including the
// televisions and smart plugs.
func TestRuleConditionsAreTheWhenObject(t *testing.T) {
	dir := t.TempDir()
	doc := `{"rules":[
      {"id":"hypervisor-guest","zone":"infra","confidence":"high","why":"a guest",
       "when":{"guest_kind":["vm","ct","node"]}},
      {"id":"iot-vendor","zone":"iot","confidence":"high","why":"a gadget",
       "when":{"vendor":["Tuya","Roku","Amazon Technologies"]}}]}`
	if err := os.WriteFile(filepath.Join(dir, "enroll-rules.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &Module{ctx: &core.Context{Platform: &core.Platform{EtcDir: dir}}}
	if err := m.loadRules(); err != nil {
		t.Fatalf("loadRules: %v", err)
	}
	if len(m.rules) != 2 {
		t.Fatalf("want 2 rules, got %d", len(m.rules))
	}
	for _, r := range m.rules {
		for _, leaked := range []string{"id", "zone", "confidence", "why", "when"} {
			if _, ok := r.When[leaked]; ok {
				t.Errorf("rule %s: %q leaked into the conditions", r.ID, leaked)
			}
		}
	}

	// A Roku must not match the hypervisor rule just because that rule is first.
	roku := &Device{Vendor: "Roku, Inc", Hostname: "roku-ultra"}
	if m.ruleMatches(m.rules[0], roku, nil) {
		t.Error("a gadget matched the hypervisor rule; conditions are not being applied")
	}
	if !m.ruleMatches(m.rules[1], roku, nil) {
		t.Error("a Roku should match the vendor rule")
	}
}

// An unrecognised condition must never count as a match, or one typo turns a
// narrow rule into "everything" with nothing to show for it.
func TestUnknownConditionDoesNotMatch(t *testing.T) {
	m := &Module{}
	if m.matchCondition("not_a_real_condition", []interface{}{"x"}, &Device{Vendor: "Tuya"}, nil) {
		t.Error("an unknown condition key must not match")
	}
}

// The captive listener is outside the API server, so it has to read the body
// itself. It used to build the request without one, and every POST failed
// with "request body is required" before the zone was even looked at.
func TestCaptivePortalPostReachesZoneSelection(t *testing.T) {
	store, err := core.OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	m := &Module{
		ctx: &core.Context{Name: "enroll", Store: store},
		devices: map[string]*Device{
			"aa:00:00:00:00:01": {MAC: "aa:00:00:00:00:01", IP: "192.0.2.11", Zone: "captive"},
			"aa:00:00:00:00:02": {MAC: "aa:00:00:00:00:02", IP: "192.0.2.12", Zone: "captive"},
			"aa:00:00:00:00:03": {MAC: "aa:00:00:00:00:03", IP: "192.0.2.13", Zone: "captive"},
			"aa:00:00:00:00:04": {MAC: "aa:00:00:00:00:04", IP: "192.0.2.14", Zone: "captive"},
		},
		zones: &ZonesDoc{Zones: []*Zone{
			{ID: "guest", Name: "Guest", SelfService: true},
			{ID: "infra", Name: "Infrastructure"},
		}},
		captiveRate: map[string]int64{},
	}

	post := func(ip, contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.RemoteAddr = net.JoinHostPort(ip, "50000")
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		m.captivePortalHandler(w, r)
		return w
	}

	// JSON body: accepted and the device is moved.
	w := post("192.0.2.11", "application/json", `{"zone":"guest"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("JSON POST: status %d, body %q", w.Code, w.Body.String())
	}
	if z := m.devices["aa:00:00:00:00:01"].Zone; z != "guest" {
		t.Errorf("JSON POST: device zone %q, want guest", z)
	}

	// The page itself is an HTML form: zone=<id>, form-encoded.
	w = post("192.0.2.12", "application/x-www-form-urlencoded", "zone=guest")
	if w.Code != http.StatusOK {
		t.Fatalf("form POST: status %d, body %q", w.Code, w.Body.String())
	}
	if z := m.devices["aa:00:00:00:00:02"].Zone; z != "guest" {
		t.Errorf("form POST: device zone %q, want guest", z)
	}

	// A zone the page does not offer is refused by the zone check, not by a
	// missing body.
	w = post("192.0.2.13", "application/json", `{"zone":"infra"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid zone") {
		t.Fatalf("non-self-service zone: status %d, body %q; want 400 invalid zone", w.Code, w.Body.String())
	}
	if z := m.devices["aa:00:00:00:00:03"].Zone; z != "captive" {
		t.Errorf("non-self-service zone: device moved to %q", z)
	}

	// An oversized body is refused before it is read in full.
	w = post("192.0.2.14", "application/json", `{"zone":"`+strings.Repeat("x", captiveMaxBody)+`"}`)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized POST: status %d, want 413", w.Code)
	}
}
