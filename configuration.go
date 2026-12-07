package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type configuration struct {
	listenAddress    string
	allowedOrigins   map[string]bool
	trustedProxies   []netip.Prefix
	successURL       string
	errorURL         string
	honeypotField    string
	turnstileSecret  string
	requestBodyLimit int64
	rateLimit        int
	rateWindow       time.Duration
	sendLimitPerHour int
	sendLimitPerDay  int
	relay            smtpRelay
}

var fieldName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

func environment(name, fallback string) string {
	if value, present := os.LookupEnv(name); present {
		return value
	}
	return fallback
}

func readConfiguration() (configuration, error) {
	settings := configuration{
		listenAddress:   environment("LISTEN_ADDRESS", ":8080"),
		allowedOrigins:  make(map[string]bool),
		successURL:      os.Getenv("SUCCESS_URL"),
		errorURL:        os.Getenv("ERROR_URL"),
		honeypotField:   environment("HONEYPOT_FIELD", "site_web"),
		turnstileSecret: os.Getenv("TURNSTILE_SECRET"),
	}
	for value := range strings.SplitSeq(os.Getenv("ALLOWED_ORIGINS"), ",") {
		origin := webOrigin(strings.TrimSpace(value), false)
		if origin == "" {
			return settings, fmt.Errorf("ALLOWED_ORIGINS requires a list of HTTP or HTTPS origins")
		}
		settings.allowedOrigins[origin] = true
	}

	if proxies := os.Getenv("TRUSTED_PROXIES"); proxies != "" {
		for value := range strings.SplitSeq(proxies, ",") {
			value = strings.TrimSpace(value)
			address, err := netip.ParseAddr(value)
			if err == nil && address.Zone() == "" {
				address = address.Unmap()
				settings.trustedProxies = append(settings.trustedProxies, netip.PrefixFrom(address, address.BitLen()))
				continue
			}
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix.Addr().Is4In6() {
				return settings, fmt.Errorf("TRUSTED_PROXIES requires IP addresses or CIDR ranges")
			}
			settings.trustedProxies = append(settings.trustedProxies, prefix.Masked())
		}
	}

	for name, value := range map[string]string{"SUCCESS_URL": settings.successURL, "ERROR_URL": settings.errorURL} {
		if !settings.allowedOrigins[webOrigin(value, true)] {
			return settings, fmt.Errorf("%s requires an absolute URL on an allowed origin", name)
		}
	}

	switch settings.honeypotField {
	case "nom", "email", "telephone", "sujet", "message", "cf-turnstile-response":
		return settings, fmt.Errorf("HONEYPOT_FIELD must differ from the other form fields")
	}
	if !fieldName.MatchString(settings.honeypotField) {
		return settings, fmt.Errorf("HONEYPOT_FIELD requires a valid field name")
	}

	var err error
	settings.requestBodyLimit, err = positiveInteger("REQUEST_BODY_LIMIT_BYTES", "131072", 1<<20)
	if err != nil {
		return settings, err
	}
	limit, err := positiveInteger("RATE_LIMIT_REQUESTS", "5", 1000000)
	if err != nil {
		return settings, err
	}
	settings.rateLimit = int(limit)
	settings.rateWindow, err = time.ParseDuration(environment("RATE_LIMIT_WINDOW", "1h"))
	if err != nil || settings.rateWindow <= 0 {
		return settings, fmt.Errorf("RATE_LIMIT_WINDOW requires a positive Go duration")
	}

	for _, quota := range []struct {
		name, fallback string
		limit          *int
	}{
		{"SEND_LIMIT_PER_HOUR", "50", &settings.sendLimitPerHour},
		{"SEND_LIMIT_PER_DAY", "200", &settings.sendLimitPerDay},
	} {
		limit, err := positiveInteger(quota.name, quota.fallback, 100000)
		if err != nil {
			return settings, err
		}
		*quota.limit = int(limit)
	}

	settings.relay, err = readRelayConfiguration()
	return settings, err
}

func positiveInteger(name, fallback string, maximum int64) (int64, error) {
	value, err := strconv.ParseInt(environment(name, fallback), 10, 64)
	if err != nil || value < 1 || value > maximum {
		return 0, fmt.Errorf("%s requires an integer from 1 to %d", name, maximum)
	}
	return value, nil
}

func webOrigin(value string, allowPath bool) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || strings.Contains(value, "#") {
		return ""
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return ""
	}
	if !allowPath && (parsed.Path != "" || parsed.ForceQuery || parsed.RawQuery != "") {
		return ""
	}
	return originOfURL(parsed)
}

func originOfURL(parsed *url.URL) string {
	port := parsed.Port()
	host := strings.ToLower(parsed.Hostname())
	switch {
	case port != "" && !(parsed.Scheme == "https" && port == "443") && !(parsed.Scheme == "http" && port == "80"):
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return parsed.Scheme + "://" + host
}

func readRelayConfiguration() (smtpRelay, error) {
	relay := smtpRelay{
		host:          os.Getenv("SMTP_HOST"),
		mode:          environment("SMTP_TLS_MODE", "starttls"),
		username:      os.Getenv("SMTP_USERNAME"),
		password:      os.Getenv("SMTP_PASSWORD"),
		from:          os.Getenv("MAIL_FROM"),
		to:            os.Getenv("MAIL_TO"),
		subjectPrefix: environment("MAIL_SUBJECT_PREFIX", "[Site] "),
	}

	if relay.host == "" || (net.ParseIP(relay.host) == nil && strings.ContainsAny(relay.host, ":/[] \t\r\n")) {
		return relay, fmt.Errorf("SMTP_HOST requires a relay hostname or IP address")
	}
	defaultPort := "587"
	switch relay.mode {
	case "implicit":
		defaultPort = "465"
	case "starttls":
	case "plaintext":
		if os.Getenv("SMTP_ALLOW_PLAINTEXT") != "true" {
			return relay, fmt.Errorf("SMTP_ALLOW_PLAINTEXT must be true to use plaintext for local tests")
		}
		defaultPort = "25"
	default:
		return relay, fmt.Errorf("SMTP_TLS_MODE requires implicit, starttls or plaintext")
	}
	port, err := positiveInteger("SMTP_PORT", defaultPort, 65535)
	if err != nil {
		return relay, err
	}
	relay.address = net.JoinHostPort(relay.host, strconv.FormatInt(port, 10))
	if relay.mode != "plaintext" && (relay.username == "" || relay.password == "" ||
		strings.ContainsRune(relay.username, 0) || strings.ContainsRune(relay.password, 0)) {
		return relay, fmt.Errorf("SMTP_USERNAME and SMTP_PASSWORD must be set and must not contain null bytes")
	}
	if relay.mode == "plaintext" && (relay.username != "" || relay.password != "") {
		return relay, fmt.Errorf("clear SMTP_USERNAME and SMTP_PASSWORD for plaintext tests")
	}
	if !validAddress(relay.from) || !validAddress(relay.to) {
		return relay, fmt.Errorf("MAIL_FROM and MAIL_TO require single email addresses")
	}
	if !validHeader(relay.subjectPrefix) || len(relay.subjectPrefix) > 100 {
		return relay, fmt.Errorf("MAIL_SUBJECT_PREFIX requires up to 100 bytes without control characters")
	}
	return relay, nil
}
