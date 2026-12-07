package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const maximumRateEntries = 10000

var errTurnstileUnavailable = errors.New("Turnstile verification is unavailable")

type rateLimiter struct {
	mutex       sync.Mutex
	entries     map[netip.Addr]rateEntry
	limit       int
	window      time.Duration
	nextCleanup time.Time
}

type rateEntry struct {
	expires time.Time
	count   int
}

func (limiter *rateLimiter) allow(address netip.Addr, now time.Time) bool {
	address = address.Unmap()
	if address.Is6() {
		address = netip.PrefixFrom(address, 64).Masked().Addr()
	}

	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()

	if !now.Before(limiter.nextCleanup) {
		for address, entry := range limiter.entries {
			if !now.Before(entry.expires) {
				delete(limiter.entries, address)
			}
		}
		limiter.nextCleanup = now.Add(min(limiter.window, time.Minute))
	}

	entry, exists := limiter.entries[address]
	if !exists && len(limiter.entries) >= maximumRateEntries {
		return false
	}
	if !now.Before(entry.expires) {
		entry = rateEntry{expires: now.Add(limiter.window)}
	}
	if entry.count >= limiter.limit {
		return false
	}
	entry.count++
	limiter.entries[address] = entry
	return true
}

type sendQuota struct {
	mutex  sync.Mutex
	hourly sendWindow
	daily  sendWindow
}

type sendWindow struct {
	attempts []time.Time
	first    int
	count    int
}

func newSendQuota(hourly, daily int) *sendQuota {
	return &sendQuota{
		hourly: sendWindow{attempts: make([]time.Time, hourly)},
		daily:  sendWindow{attempts: make([]time.Time, daily)},
	}
}

func (quota *sendQuota) allow(clock func() time.Time) bool {
	quota.mutex.Lock()
	defer quota.mutex.Unlock()

	now := clock()
	quota.hourly.expire(now.Add(-time.Hour))
	quota.daily.expire(now.Add(-24 * time.Hour))
	if quota.hourly.count == len(quota.hourly.attempts) || quota.daily.count == len(quota.daily.attempts) {
		return false
	}
	quota.hourly.record(now)
	quota.daily.record(now)
	return true
}

func (window *sendWindow) expire(cutoff time.Time) {
	for window.count > 0 && !window.attempts[window.first].After(cutoff) {
		window.first = (window.first + 1) % len(window.attempts)
		window.count--
	}
}

func (window *sendWindow) record(now time.Time) {
	next := (window.first + window.count) % len(window.attempts)
	window.attempts[next] = now
	window.count++
}

func requestOrigin(request *http.Request) string {
	switch origins := request.Header.Values("Origin"); len(origins) {
	case 0:
		referers := request.Header.Values("Referer")
		if len(referers) == 1 {
			return webOrigin(referers[0], true)
		}
	case 1:
		return webOrigin(origins[0], false)
	}
	return ""
}

func clientAddress(request *http.Request, proxies []netip.Prefix) netip.Addr {
	host, _, _ := net.SplitHostPort(request.RemoteAddr)
	peer, _ := netip.ParseAddr(host)
	peer = peer.WithZone("").Unmap()
	address := peer

	// Walk from the nearest proxy to the first untrusted address.
	headers := request.Header.Values("X-Forwarded-For")
	for index := len(headers) - 1; index >= 0; index-- {
		hops := strings.Split(headers[index], ",")
		for hop := len(hops) - 1; hop >= 0; hop-- {
			if !trustedProxy(address, proxies) {
				return address
			}
			forwarded, err := netip.ParseAddr(strings.TrimSpace(hops[hop]))
			if err != nil || forwarded.Zone() != "" {
				return peer
			}
			address = forwarded.Unmap()
		}
	}
	return address
}

func trustedProxy(address netip.Addr, proxies []netip.Prefix) bool {
	for _, proxy := range proxies {
		if proxy.Contains(address) {
			return true
		}
	}
	return false
}

type turnstileVerifier struct {
	secret   string
	endpoint string
	client   *http.Client
}

func (verifier turnstileVerifier) verify(ctx context.Context, token, hostname string) (bool, []string, error) {
	if len(token) == 0 || len(token) > 2048 {
		return false, nil, nil
	}

	values := url.Values{"secret": {verifier.secret}, "response": {token}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, verifier.endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return false, nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := verifier.client.Do(request)
	if err != nil {
		return false, nil, err
	}
	defer response.Body.Close()
	var result struct {
		Success    bool     `json:"success"`
		Hostname   string   `json:"hostname"`
		ErrorCodes []string `json:"error-codes"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&result); err != nil {
		return false, nil, err
	}
	codes := safeTurnstileCodes(result.ErrorCodes)
	if response.StatusCode != http.StatusOK {
		return false, codes, errTurnstileUnavailable
	}
	return result.Success && strings.EqualFold(result.Hostname, hostname), codes, nil
}

func safeTurnstileCodes(codes []string) []string {
	var safe []string
	for _, code := range codes {
		switch code {
		case "missing-input-secret", "invalid-input-secret", "missing-input-response",
			"invalid-input-response", "bad-request", "timeout-or-duplicate", "internal-error":
		default:
			code = "unknown"
		}
		if !slices.Contains(safe, code) {
			safe = append(safe, code)
		}
	}
	return safe
}
