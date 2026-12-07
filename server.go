package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type contactHandler struct {
	settings configuration
	limiter  *rateLimiter
	verify   func(context.Context, string, string) (bool, error)
	send     func(context.Context, submission) error
	logger   *log.Logger
}

func newServer(settings configuration, logger *log.Logger) *http.ServeMux {
	contact := contactHandler{
		settings: settings,
		limiter: &rateLimiter{
			entries: make(map[netip.Addr]rateEntry),
			limit:   settings.rateLimit,
			window:  settings.rateWindow,
		},
		send:   settings.relay.send,
		logger: logger,
	}
	if settings.turnstileSecret != "" {
		verifier := turnstileVerifier{
			secret:   settings.turnstileSecret,
			endpoint: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
			client: &http.Client{
				Timeout:       5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		}
		contact.verify = verifier.verify
	}

	mux := http.NewServeMux()
	mux.Handle("POST /contact", contact)
	mux.HandleFunc("GET /sante", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "text/plain; charset=utf-8")
		response.Write([]byte("OK\n"))
	})
	return mux
}

func (handler contactHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Add("Vary", "Origin, Referer, Accept")
	origin := requestOrigin(request)
	if handler.settings.allowedOrigins[origin] {
		response.Header().Set("Access-Control-Allow-Origin", origin)
	}
	result := handler.process(request, response, origin)
	handler.logger.Print(result.outcome)

	if acceptsJSON(request.Header.Values("Accept")) {
		response.Header().Set("Content-Type", "application/json; charset=utf-8")
		response.WriteHeader(result.status)
		json.NewEncoder(response).Encode(struct {
			Message string `json:"message"`
		}{result.message})
		return
	}
	destination := handler.settings.errorURL
	if result.status == http.StatusOK {
		destination = handler.settings.successURL
	}
	http.Redirect(response, request, destination, http.StatusSeeOther)
}

type contactResult struct {
	status  int
	outcome string
	message string
}

func (handler contactHandler) process(request *http.Request, response http.ResponseWriter, origin string) contactResult {
	if !handler.settings.allowedOrigins[origin] {
		return contactResult{http.StatusForbidden, "origin_rejected", "Ce site ne peut pas envoyer le formulaire."}
	}
	address := clientAddress(request, handler.settings.trustedProxies)
	if !handler.limiter.allow(address, time.Now()) {
		return contactResult{http.StatusTooManyRequests, "rate_limited", "Trop de tentatives. Réessayez plus tard."}
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return contactResult{http.StatusUnsupportedMediaType, "format_rejected", "Le format du formulaire est incorrect."}
	}
	request.Body = http.MaxBytesReader(response, request.Body, handler.settings.requestBodyLimit)
	if err := request.ParseForm(); err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			return contactResult{http.StatusRequestEntityTooLarge, "body_too_large", "Le formulaire est trop volumineux."}
		}
		return contactResult{http.StatusBadRequest, "form_rejected", "Le formulaire est incorrect."}
	}
	honeypot := request.PostForm[handler.settings.honeypotField]
	if len(honeypot) > 1 || (len(honeypot) == 1 && honeypot[0] != "") {
		return contactResult{http.StatusBadRequest, "honeypot_rejected", "L’envoi du formulaire a été refusé."}
	}
	form, message := validateForm(request.PostForm)
	if message != "" {
		return contactResult{http.StatusBadRequest, "validation_failed", message}
	}

	if handler.verify != nil {
		source, _ := url.Parse(origin)
		valid, err := handler.verify(request.Context(), request.PostForm.Get("cf-turnstile-response"), source.Hostname())
		if err != nil {
			return contactResult{http.StatusServiceUnavailable, "turnstile_unavailable", "La vérification est indisponible. Réessayez plus tard."}
		}
		if !valid {
			return contactResult{http.StatusBadRequest, "turnstile_rejected", "La vérification a échoué. Réessayez."}
		}
	}
	if err := handler.send(request.Context(), form); err != nil {
		return contactResult{http.StatusServiceUnavailable, "relay_failed", "Le message n’a pas pu être envoyé. Réessayez plus tard."}
	}
	return contactResult{http.StatusOK, "sent", "Votre message a été envoyé."}
}

func acceptsJSON(headers []string) bool {
	var jsonQuality, htmlQuality float64
	for mediaRange := range strings.SplitSeq(strings.Join(headers, ","), ",") {
		mediaType, parameters, err := mime.ParseMediaType(mediaRange)
		if err != nil {
			continue
		}
		quality := 1.0
		if value, present := parameters["q"]; present {
			quality, err = strconv.ParseFloat(value, 64)
			if err != nil || quality < 0 || quality > 1 {
				continue
			}
		}
		switch mediaType {
		case "application/json":
			jsonQuality = max(jsonQuality, quality)
		case "text/html":
			htmlQuality = max(htmlQuality, quality)
		}
	}
	return jsonQuality > 0 && jsonQuality >= htmlQuality
}
