package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestContactEndToEnd(t *testing.T) {
	serverTLS, clientTLS := relayCertificates(t)
	for _, test := range []struct {
		name, mode, mechanism string
		wantJSON, available   bool
	}{
		{"STARTTLS and PLAIN", "starttls", "PLAIN", true, true},
		{"implicit TLS and LOGIN", "implicit", "LOGIN", false, true},
		{"STARTTLS refused", "starttls", "PLAIN", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := testSettings()
			settings.relay = smtpRelay{
				host: "127.0.0.1", mode: test.mode, tlsConfiguration: clientTLS,
				username: "relay-user", password: "relay-password",
				from: "formulaire@guenola-sahut.fr", to: "destination@example.com", subjectPrefix: "[Site] ",
			}
			address, result := fakeRelay(t, serverTLS, settings.relay, test.mechanism, test.available)
			settings.relay.address = address
			var logs bytes.Buffer
			server := httptest.NewServer(newServer(settings, log.New(&logs, "", 0)))
			defer server.Close()
			client := server.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

			response, err := client.Get(server.URL + "/sante")
			if err != nil {
				t.Fatal(err)
			}
			health, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != http.StatusOK || string(health) != "OK\n" {
				t.Fatalf("health check: status %d, body %q, error %v", response.StatusCode, health, err)
			}

			form := sampleForm()
			form.Set("to", "other@example.net")
			request, err := http.NewRequest(http.MethodPost, server.URL+"/contact", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", siteOrigin)
			if test.wantJSON {
				request.Header.Set("Accept", "application/json")
			}
			response, err = client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil {
				t.Fatal(err)
			}

			delivered := <-result
			if delivered.err != nil {
				t.Fatal(delivered.err)
			}
			if !test.available {
				if response.StatusCode != http.StatusServiceUnavailable || len(delivered.commands) != 2 ||
					delivered.commands[1] != "STARTTLS" || logs.String() != "relay_error stage=starttls code=454\nrelay_failed\n" {
					t.Fatalf("expected to stop at STARTTLS, got HTTP %d, commands %q and logs %q", response.StatusCode, delivered.commands, logs.String())
				}
				return
			}
			if test.wantJSON {
				if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "Votre message a été envoyé.") ||
					response.Header.Get("Access-Control-Allow-Origin") != siteOrigin {
					t.Fatalf("unexpected JSON response: %d %q", response.StatusCode, body)
				}
			} else if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != settings.successURL {
				t.Fatalf("unexpected redirect: %d %q", response.StatusCode, response.Header.Get("Location"))
			}
			if logs.String() != "sent\n" {
				t.Fatalf("unexpected logs: %q", logs.String())
			}
			assertMessage(t, delivered.message, settings.relay, form.Get("sujet"))
		})
	}
}

func assertMessage(t *testing.T, data []byte, relay smtpRelay, subject string) {
	t.Helper()
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"From": relay.from, "To": relay.to, "Reply-To": "visiteur@example.net",
		"Content-Type": "text/plain; charset=UTF-8", "Content-Transfer-Encoding": "quoted-printable",
	} {
		if got := message.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	got, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil || got != relay.subjectPrefix+subject {
		t.Errorf("subject = %q, error = %v", got, err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Nom : Camille", "E-mail : visiteur@example.net", "Téléphone : 0123456789",
		"Sujet : " + subject, "Bonjour !", ".À bientôt."} {
		if !bytes.Contains(body, []byte(text)) {
			t.Errorf("body lacks %q", text)
		}
	}
}

type relayResult struct {
	commands []string
	message  []byte
	err      error
}

func fakeRelay(t *testing.T, serverTLS *tls.Config, relay smtpRelay, mechanism string, available bool) (string, <-chan relayResult) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	result := make(chan relayResult, 1)
	go func() {
		var delivery relayResult
		delivery.err = delivery.receive(listener, serverTLS, relay, mechanism, available)
		result <- delivery
	}()
	return listener.Addr().String(), result
}

func (delivery *relayResult) receive(listener *net.TCPListener, serverTLS *tls.Config, relay smtpRelay, mechanism string, available bool) error {
	peer, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}

	var connection net.Conn = peer
	if relay.mode == "implicit" {
		connection = tls.Server(peer, serverTLS)
	}
	reader := textproto.NewReader(bufio.NewReader(connection))
	writer := textproto.NewWriter(bufio.NewWriter(connection))
	expect := func(prefix string) error {
		line, err := reader.ReadLine()
		if err != nil {
			return err
		}
		delivery.commands = append(delivery.commands, line)
		if !strings.HasPrefix(line, prefix) {
			return fmt.Errorf("SMTP command %q does not start with %q", line, prefix)
		}
		return nil
	}

	if err := writer.PrintfLine("220 localhost ESMTP"); err != nil {
		return err
	}
	if err := expect("EHLO "); err != nil {
		return err
	}
	if relay.mode == "starttls" {
		if err := writer.PrintfLine("250-localhost\r\n250 STARTTLS"); err != nil {
			return err
		}
		if err := expect("STARTTLS"); err != nil {
			return err
		}
		if !available {
			return writer.PrintfLine("454 TLS unavailable for formulaire@guenola-sahut.fr")
		}
		if err := writer.PrintfLine("220 Ready for TLS"); err != nil {
			return err
		}
		connection = tls.Server(peer, serverTLS)
		reader = textproto.NewReader(bufio.NewReader(connection))
		writer = textproto.NewWriter(bufio.NewWriter(connection))
		if err := expect("EHLO "); err != nil {
			return err
		}
	}

	encode := base64.StdEncoding.EncodeToString
	exchange := func(reply, command string) error {
		if err := writer.PrintfLine("%s", reply); err != nil {
			return err
		}
		return expect(command)
	}
	if mechanism == "PLAIN" {
		if err := exchange("250-localhost\r\n250 AUTH PLAIN", "AUTH PLAIN "+encode([]byte("\x00"+relay.username+"\x00"+relay.password))); err != nil {
			return err
		}
	} else {
		for _, step := range [][2]string{
			{"250-localhost\r\n250 AUTH LOGIN", "AUTH LOGIN"},
			{"334 " + encode([]byte("Username:")), encode([]byte(relay.username))},
			{"334 " + encode([]byte("Password:")), encode([]byte(relay.password))},
		} {
			if err := exchange(step[0], step[1]); err != nil {
				return err
			}
		}
	}
	for _, step := range [][2]string{
		{"235 Authenticated", "MAIL FROM:<" + relay.from + ">"},
		{"250 Sender accepted", "RCPT TO:<" + relay.to + ">"},
		{"250 Recipient accepted", "DATA"},
	} {
		if err := exchange(step[0], step[1]); err != nil {
			return err
		}
	}
	if err := writer.PrintfLine("354 Enter data"); err != nil {
		return err
	}
	delivery.message, err = reader.ReadDotBytes()
	if err != nil {
		return err
	}
	if err := exchange("250 Message accepted", "QUIT"); err != nil {
		return err
	}
	return writer.PrintfLine("221 Goodbye")
}

func relayCertificates(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}}, MinVersion: tls.VersionTLS12},
		&tls.Config{ServerName: "127.0.0.1", RootCAs: roots, MinVersion: tls.VersionTLS12}
}

func TestMessageIdentifier(t *testing.T) {
	relay := smtpRelay{from: "formulaire@guenola-sahut.fr"}
	form, _ := validateForm(sampleForm())
	identifier := func() string {
		t.Helper()
		message, err := mail.ReadMessage(bytes.NewReader(relay.email(form)))
		if err != nil {
			t.Fatal(err)
		}
		return message.Header.Get("Message-ID")
	}
	first, second := identifier(), identifier()
	if !strings.HasPrefix(first, "<") || !strings.HasSuffix(first, "@guenola-sahut.fr>") || first == second {
		t.Fatalf("expected unique identifiers on the sender domain, got %q and %q", first, second)
	}
}
