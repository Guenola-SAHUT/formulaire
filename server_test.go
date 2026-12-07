package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const siteOrigin = "https://test.guenola-sahut.fr"

func sampleForm() url.Values {
	return url.Values{
		"nom": {"Camille"}, "email": {"visiteur@example.net"}, "telephone": {"0123456789"},
		"sujet": {"Peinture à l’huile"}, "message": {"Bonjour !\n.À bientôt."}, "site_web": {""},
	}
}

func testSettings() configuration {
	return configuration{
		allowedOrigins: map[string]bool{siteOrigin: true}, successURL: siteOrigin + "/contact/merci",
		errorURL: siteOrigin + "/contact/erreur", honeypotField: "site_web",
		requestBodyLimit: 131072, rateLimit: 5, rateWindow: time.Hour,
		sendLimitPerHour: 50, sendLimitPerDay: 200,
	}
}

func formRequest(values url.Values) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader(values.Encode()))
	request.Header.Set("Origin", siteOrigin)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	return request
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name, field string
		values      []string
		valid       bool
	}{
		{name: "valid", valid: true},
		{"missing name", "nom", nil, false},
		{"missing telephone", "telephone", nil, true},
		{"missing subject", "sujet", nil, false},
		{"invalid address", "email", []string{"Camille <example@example.com>"}, false},
		{"missing email", "email", nil, false},
		{"duplicate email", "email", []string{"a@example.net", "b@example.net"}, false},
		{"missing message", "message", nil, false},
		{"maximum message with multibyte characters", "message", []string{strings.Repeat("🎨", 5000)}, true},
		{"message too long", "message", []string{strings.Repeat("é", 5001)}, false},
		{"invalid UTF-8", "message", []string{"\xff"}, false},
		{"subject injection", "sujet", []string{"Peinture\r\nBcc: other@example.net"}, false},
		{"email injection", "email", []string{"visiteur@example.net\r\n"}, false},
		{"message newline", "message", []string{"Bonjour.\r\nÀ bientôt."}, true},
		{"message at limit with CRLF", "message", []string{strings.Repeat("a\r\n", 2500)}, true},
		{"message above limit with CRLF", "message", []string{strings.Repeat("a\r\n", 2500) + "b"}, false},
		{"name newline", "nom", []string{"Camille\r\n"}, false},
		{"telephone newline", "telephone", []string{"0123\n4567"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			form := sampleForm()
			if test.field != "" {
				form[test.field] = test.values
			}
			_, message := validateForm(form)
			if (message == "") != test.valid {
				t.Fatalf("valid = %v, message = %q", test.valid, message)
			}
		})
	}
}

func TestHoneypot(t *testing.T) {
	settings := testSettings()
	settings.honeypotField = "entreprise"
	handler := newServer(settings, log.New(io.Discard, "", 0))
	for _, values := range [][]string{{"robot"}, {" "}, {"", ""}} {
		form := sampleForm()
		form["entreprise"] = values
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, formRequest(form))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "a été refusé") {
			t.Fatalf("unexpected response: %d %q", response.Code, response.Body)
		}
	}
}

func TestRateLimit(t *testing.T) {
	limiter := rateLimiter{entries: make(map[netip.Addr]*rateEntry), limit: 2, window: time.Hour}
	now := time.Now()
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	if !limiter.allow(first, now) || !limiter.allow(first, now) || limiter.allow(first, now) {
		t.Fatal("expected to allow only the first two requests")
	}
	if !limiter.allow(second, now) || !limiter.allow(first, now.Add(time.Hour)) {
		t.Fatal("expected a separate limit for each IP and a reset at expiry")
	}
}

func TestOrigin(t *testing.T) {
	cases := []struct {
		name, origin, referer string
		allowed               bool
	}{
		{"origin", siteOrigin, "", true},
		{"referer", "", siteOrigin + "/contact?source=menu", true},
		{"default port and case", "https://TEST.guenola-sahut.fr:443", "", true},
		{"wrong origin", "https://example.net", siteOrigin, false},
		{"null origin", "null", siteOrigin, false},
		{"wrong port", siteOrigin + ":8443", "", false},
		{"prefix match", siteOrigin + ".example.net", "", false},
		{"wrong scheme", "http://test.guenola-sahut.fr", "", false},
		{"missing origin and referer", "", "", false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := formRequest(sampleForm())
			request.Header.Del("Origin")
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			request.Header.Set("Referer", test.referer)
			if allowed := testSettings().allowedOrigins[requestOrigin(request)]; allowed != test.allowed {
				t.Fatalf("allowed = %v", allowed)
			}
		})
	}
}

func TestProxyAddress(t *testing.T) {
	request := formRequest(sampleForm())
	request.RemoteAddr = "192.0.2.1:1234"
	request.Header.Add("X-Forwarded-For", "spoofed, 198.51.100.4")
	request.Header.Add("X-Forwarded-For", "192.0.2.2")
	if got := clientAddress(request, nil).String(); got != "192.0.2.1" {
		t.Fatalf("untrusted peer resolved to %s", got)
	}
	proxies := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")}
	if got := clientAddress(request, proxies).String(); got != "198.51.100.4" {
		t.Fatalf("trusted proxy chain resolved to %s", got)
	}
	request.Header.Add("X-Forwarded-For", "invalid")
	if got := clientAddress(request, proxies).String(); got != "192.0.2.1" {
		t.Fatalf("invalid hop resolved to %s", got)
	}
}

func TestRequestRejection(t *testing.T) {
	settings := testSettings()
	settings.requestBodyLimit = 64
	settings.rateLimit = 2
	var logs bytes.Buffer
	handler := newServer(settings, log.New(&logs, "", 0))
	cases := []struct {
		origin, mediaType string
		status            int
	}{
		{"https://example.net", "application/x-www-form-urlencoded", http.StatusForbidden},
		{siteOrigin, "text/plain", http.StatusUnsupportedMediaType},
		{siteOrigin, "application/x-www-form-urlencoded", http.StatusRequestEntityTooLarge},
		{siteOrigin, "application/x-www-form-urlencoded", http.StatusTooManyRequests},
	}
	for _, test := range cases {
		request := formRequest(sampleForm())
		request.Header.Set("Origin", test.origin)
		request.Header.Set("Content-Type", test.mediaType)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("status = %d, want %d", response.Code, test.status)
		}
	}
	if got := logs.String(); got != "origin_rejected\nformat_rejected\nbody_too_large\nrate_limited\n" {
		t.Fatalf("unexpected logs: %q", got)
	}
}

func TestDefaultRequestBodyLimit(t *testing.T) {
	for name, value := range map[string]string{
		"ALLOWED_ORIGINS": siteOrigin,
		"SUCCESS_URL":     siteOrigin + "/contact/merci",
		"ERROR_URL":       siteOrigin + "/contact/erreur",
		"SMTP_HOST":       "localhost", "SMTP_TLS_MODE": "starttls",
		"SMTP_USERNAME": "test", "SMTP_PASSWORD": "test",
		"MAIL_FROM": "formulaire@guenola-sahut.fr", "MAIL_TO": "destination@example.com",
	} {
		t.Setenv(name, value)
	}
	t.Setenv("REQUEST_BODY_LIMIT_BYTES", "")
	if err := os.Unsetenv("REQUEST_BODY_LIMIT_BYTES"); err != nil {
		t.Fatal(err)
	}
	settings, err := readConfiguration()
	if err != nil {
		t.Fatal(err)
	}
	if settings.requestBodyLimit != 131072 {
		t.Fatalf("default body limit = %d, want 131072", settings.requestBodyLimit)
	}

	form := sampleForm()
	form.Set("message", strings.Repeat("🎨", 5000))
	form.Set("nom", strings.Repeat("🎨", 200))
	form.Set("sujet", strings.Repeat("🎨", 200))
	form.Set("telephone", strings.Repeat("🎨", 50))
	form.Set("cf-turnstile-response", strings.Repeat("+", 2048))
	contact := newContactHandler(settings, log.New(io.Discard, "", 0))
	contact.verify = func(context.Context, string, string) (bool, []string, error) {
		return true, nil, nil
	}
	contact.send = func(context.Context, submission) error { return nil }

	for _, test := range []struct {
		padding int
		status  int
	}{{0, http.StatusOK}, {131072, http.StatusRequestEntityTooLarge}} {
		form.Set("padding", strings.Repeat("a", test.padding))
		response := httptest.NewRecorder()
		contact.ServeHTTP(response, formRequest(form))
		if response.Code != test.status {
			t.Errorf("with %d bytes of padding: HTTP %d, want %d", test.padding, response.Code, test.status)
		}
	}
}

func TestErrorRedirect(t *testing.T) {
	settings := testSettings()
	settings.errorURL += "?lang=fr&raison=previous"
	settings.rateLimit = 1
	handler := newServer(settings, log.New(io.Discard, "", 0))
	for _, reason := range []string{"invalide", "limite"} {
		request := formRequest(url.Values{"raison": {"private data"}})
		request.Header.Set("Accept", "text/html, application/json;q=0")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := siteOrigin + "/contact/erreur?lang=fr&raison=" + reason
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != want {
			t.Fatalf("unexpected response: %d %q, want redirect to %q", response.Code, response.Header().Get("Location"), want)
		}
	}

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, formRequest(sampleForm()))
	if response.Code != http.StatusTooManyRequests || !strings.Contains(response.Body.String(), "Trop de tentatives") {
		t.Errorf("unexpected JSON response: %d %s", response.Code, response.Body)
	}
}

func TestTurnstile(t *testing.T) {
	for _, test := range []struct {
		name, token, hostname string
		success               bool
		allowed               bool
	}{
		{"valid", "test-token", "test.guenola-sahut.fr", true, true},
		{"missing", "", "", true, false},
		{"wrong hostname", "test-token", "example.net", true, false},
		{"failed", "test-token", "test.guenola-sahut.fr", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if err := request.ParseForm(); err != nil || request.Method != http.MethodPost ||
					request.PostForm.Get("secret") != "test-secret" || request.PostForm.Get("response") != test.token || test.token == "" {
					t.Error("unexpected verification request")
				}
				fmt.Fprintf(response, `{"success":%t,"hostname":%q,"error-codes":["invalid-input-response","visitor@example.net"]}`, test.success, test.hostname)
			}))
			defer fake.Close()
			verifier := turnstileVerifier{secret: "test-secret", endpoint: fake.URL, client: fake.Client()}
			allowed, codes, err := verifier.verify(context.Background(), test.token, "test.guenola-sahut.fr")
			if err != nil || allowed != test.allowed {
				t.Fatalf("allowed = %v, error = %v", allowed, err)
			}
			if test.token != "" && strings.Join(codes, ",") != "invalid-input-response,unknown" {
				t.Fatalf("unexpected verification codes %q", codes)
			}
		})
	}
}

func TestPlaintextConfiguration(t *testing.T) {
	t.Setenv("SMTP_HOST", "localhost")
	t.Setenv("SMTP_PORT", "2525")
	t.Setenv("SMTP_TLS_MODE", "plaintext")
	t.Setenv("SMTP_ALLOW_PLAINTEXT", "false")
	t.Setenv("SMTP_USERNAME", "")
	t.Setenv("SMTP_PASSWORD", "")
	t.Setenv("MAIL_FROM", "formulaire@guenola-sahut.fr")
	t.Setenv("MAIL_TO", "destination@example.com")
	if _, err := readRelayConfiguration(); err == nil {
		t.Fatal("expected to refuse plaintext by default")
	}
	t.Setenv("SMTP_ALLOW_PLAINTEXT", "true")
	if _, err := readRelayConfiguration(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_USERNAME", "username")
	t.Setenv("SMTP_PASSWORD", "password")
	if _, err := readRelayConfiguration(); err == nil {
		t.Fatal("expected to refuse plaintext credentials")
	}
}

func TestIPv6RateLimit(t *testing.T) {
	limiter := rateLimiter{entries: make(map[netip.Addr]*rateEntry), limit: 1, window: time.Hour}
	now := time.Now()
	if !limiter.allow(netip.MustParseAddr("2001:db8:0:1::1"), now) {
		t.Fatal("first address in the prefix was rejected")
	}
	if limiter.allow(netip.MustParseAddr("2001:db8:0:1::2"), now) {
		t.Fatal("another address in the same IPv6 /64 bypassed the limit")
	}
	if !limiter.allow(netip.MustParseAddr("2001:db8:0:2::1"), now) {
		t.Fatal("another IPv6 /64 should have its own limit")
	}
}

func TestRateLimitMapCapacity(t *testing.T) {
	limiter := rateLimiter{entries: make(map[netip.Addr]*rateEntry), limit: 1, window: time.Hour}
	now := time.Now()
	earliest := netip.MustParseAddr("192.0.2.1")
	address := earliest.Next()
	if !limiter.allow(earliest, now) {
		t.Fatal("first address was rejected")
	}
	for i := 1; i < maximumRateEntries; i++ {
		if !limiter.allow(address, now.Add(time.Second)) {
			t.Fatal("map reached capacity too early")
		}
		address = address.Next()
	}
	if !limiter.allow(address, now.Add(2*time.Second)) || len(limiter.entries) != maximumRateEntries {
		t.Fatal("map did not make room for a new client")
	}
	if _, found := limiter.entries[earliest]; found {
		t.Fatal("map did not evict the earliest expiry")
	}
	if limiter.allow(earliest.Next(), now.Add(2*time.Second)) {
		t.Fatal("map lost an active client limit")
	}
	if !limiter.allow(earliest, now.Add(time.Hour+2*time.Second)) || len(limiter.entries) != 1 {
		t.Fatal("map did not remove expired entries")
	}
}

func TestSendQuota(t *testing.T) {
	quota := newSendQuota(2, 3)
	now := time.Now()

	for _, test := range []struct {
		elapsed time.Duration
		allowed bool
	}{
		{0, true},
		{time.Minute, true},
		{time.Hour - time.Second, false},
		{time.Hour, true},
		{2 * time.Hour, false},
		{24*time.Hour - time.Second, false},
		{24 * time.Hour, true},
	} {
		if got := quota.allow(func() time.Time { return now.Add(test.elapsed) }); got != test.allowed {
			t.Errorf("at %v: allowed = %v, want %v", test.elapsed, got, test.allowed)
		}
	}
}

func TestGlobalSendLimitAcrossClients(t *testing.T) {
	settings := testSettings()
	settings.sendLimitPerHour = 1
	contact := newContactHandler(settings, log.New(io.Discard, "", 0))
	var delivered int
	contact.send = func(context.Context, submission) error {
		delivered++
		return nil
	}

	first := formRequest(sampleForm())
	first.RemoteAddr = "192.0.2.1:1234"
	response := httptest.NewRecorder()
	contact.ServeHTTP(response, first)
	if response.Code != http.StatusOK {
		t.Fatalf("first request: HTTP %d", response.Code)
	}
	for index, accept := range []string{"application/json", "text/html"} {
		request := formRequest(sampleForm())
		request.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", index+2)
		request.Header.Set("Accept", accept)
		response = httptest.NewRecorder()
		contact.ServeHTTP(response, request)
		if accept == "text/html" {
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != settings.errorURL+"?raison=quota" {
				t.Errorf("browser: HTTP %d, location %q", response.Code, response.Header().Get("Location"))
			}
		} else if response.Code != http.StatusTooManyRequests || !strings.Contains(response.Body.String(), "Réessayez plus tard") {
			t.Errorf("JSON: HTTP %d, body %s", response.Code, response.Body)
		}
	}
	if delivered != 1 {
		t.Errorf("sent %d messages, want 1", delivered)
	}
}

func TestDeliveryContinuesIfClientDisconnects(t *testing.T) {
	contact := newContactHandler(testSettings(), log.New(io.Discard, "", 0))
	request := formRequest(sampleForm())
	ctx, cancel := context.WithCancel(request.Context())
	request = request.WithContext(ctx)
	cancel()
	contact.send = func(ctx context.Context, _ submission) error {
		return ctx.Err()
	}
	response := httptest.NewRecorder()
	contact.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Errorf("delivery failed after cancellation: HTTP %d", response.Code)
	}
}

func TestHTTPPanicLogOmitsRequestData(t *testing.T) {
	var logs bytes.Buffer
	handler := logHTTPPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("visitor@example.net")
	}), log.New(&logs, "", 0))

	defer func() {
		if recovered := recover(); recovered != http.ErrAbortHandler {
			t.Errorf("server did not abort the response: %v", recovered)
		}
		if !strings.HasPrefix(logs.String(), "http_panic function=") || strings.Contains(logs.String(), "@") {
			t.Errorf("unexpected panic log: %q", logs.String())
		}
	}()
	handler.ServeHTTP(httptest.NewRecorder(), formRequest(sampleForm()))
}
