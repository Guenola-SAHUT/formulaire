package main

import (
	"net/mail"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

type submission struct {
	name      string
	email     string
	telephone string
	subject   string
	message   string
}

func validateForm(values url.Values) (submission, string) {
	form := submission{
		name:      strings.TrimSpace(values.Get("nom")),
		email:     strings.TrimSpace(values.Get("email")),
		telephone: strings.TrimSpace(values.Get("telephone")),
		subject:   strings.TrimSpace(values.Get("sujet")),
		message:   strings.ReplaceAll(values.Get("message"), "\r\n", "\n"),
	}
	for _, name := range []string{"nom", "email", "telephone", "sujet", "message", "cf-turnstile-response"} {
		if len(values[name]) > 1 {
			return form, "Un champ du formulaire est présent plusieurs fois."
		}
		if !utf8.ValidString(values.Get(name)) {
			return form, "Le formulaire doit utiliser le codage UTF-8."
		}
	}
	switch {
	case !validHeader(values.Get("nom")) || form.name == "" || utf8.RuneCountInString(form.name) > 200:
		return form, "Indiquez votre nom sur une seule ligne (200 caractères maximum)."
	case !validHeader(values.Get("email")) || !validAddress(form.email):
		return form, "Indiquez une adresse e-mail valide."
	case !validHeader(values.Get("telephone")) || utf8.RuneCountInString(form.telephone) > 50:
		return form, "Indiquez le numéro de téléphone sur une seule ligne (50 caractères maximum)."
	case !validHeader(values.Get("sujet")) || form.subject == "" || utf8.RuneCountInString(form.subject) > 200:
		return form, "Indiquez un sujet sur une seule ligne (200 caractères maximum)."
	case strings.TrimSpace(form.message) == "" || utf8.RuneCountInString(form.message) > 5000:
		return form, "Saisissez un message de 5000 caractères maximum."
	}
	return form, ""
}

func validHeader(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func validAddress(value string) bool {
	if len(value) > 254 || !validHeader(value) || strings.ContainsFunc(value, func(character rune) bool {
		return character > 127
	}) {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && address.Name == ""
}
