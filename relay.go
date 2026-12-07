package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strings"
	"time"
)

type smtpRelay struct {
	host, address, mode string
	username, password  string
	from, to            string
	subjectPrefix       string
	// A nil value uses the system trust store.
	tlsConfiguration *tls.Config
}

func (relay smtpRelay) send(ctx context.Context, form submission) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var dialer net.Dialer
	connection, err := dialer.DialContext(ctx, "tcp", relay.address)
	if err != nil {
		return err
	}
	closeConnection := connection.Close
	defer closeConnection()
	stop := context.AfterFunc(ctx, func() { closeConnection() })
	defer stop()

	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return err
	}

	tlsConfiguration := &tls.Config{ServerName: relay.host, MinVersion: tls.VersionTLS12}
	if relay.tlsConfiguration != nil {
		tlsConfiguration = relay.tlsConfiguration
	}
	if relay.mode == "implicit" {
		connection = tls.Client(connection, tlsConfiguration)
	}

	client, err := smtp.NewClient(connection, relay.host)
	if err != nil {
		return err
	}
	defer client.Close()

	if relay.mode == "starttls" {
		if err := client.StartTLS(tlsConfiguration); err != nil {
			return err
		}
	}
	if relay.mode != "plaintext" {
		if err := relay.authenticate(client); err != nil {
			return err
		}
	}
	if err := client.Mail(relay.from); err != nil {
		return err
	}
	if err := client.Rcpt(relay.to); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(relay.email(form)); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}

	// The relay accepted the message. A disconnect at QUIT cannot undo it.
	_ = client.Quit()
	return nil
}

func (relay smtpRelay) authenticate(client *smtp.Client) error {
	present, mechanisms := client.Extension("AUTH")
	if !present {
		return errors.New("SMTP relay does not advertise authentication")
	}
	supported := strings.Fields(strings.ToUpper(mechanisms))
	for _, mechanism := range supported {
		if mechanism == "PLAIN" {
			return client.Auth(smtp.PlainAuth("", relay.username, relay.password, relay.host))
		}
	}
	for _, mechanism := range supported {
		if mechanism == "LOGIN" {
			return client.Auth(loginAuthentication{relay.username, relay.password})
		}
	}
	return errors.New("SMTP relay does not advertise PLAIN or LOGIN authentication")
}

type loginAuthentication struct{ username, password string }

func (authentication loginAuthentication) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("SMTP LOGIN requires TLS")
	}
	return "LOGIN", nil, nil
}

func (authentication loginAuthentication) Next(challenge []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(challenge))) {
	case "username:", "username":
		return []byte(authentication.username), nil
	case "password:", "password":
		return []byte(authentication.password), nil
	default:
		return nil, errors.New("unexpected SMTP LOGIN challenge")
	}
}

func (relay smtpRelay) email(form submission) []byte {
	var message bytes.Buffer
	subject := relay.subjectPrefix + form.subject
	encoded := mime.BEncoding.Encode("UTF-8", subject)
	if encoded != subject {
		encoded = strings.ReplaceAll(encoded, "?= =?", "?=\r\n =?")
	}
	fmt.Fprintf(&message, "From: %s\r\nTo: %s\r\nReply-To: %s\r\nSubject: %s\r\n",
		relay.from, relay.to, form.email, encoded)
	fmt.Fprintf(&message, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	message.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")

	body := quotedprintable.NewWriter(&message)
	fmt.Fprintf(body, "Nom : %s\r\nE-mail : %s\r\nTéléphone : %s\r\nSujet : %s\r\n\r\n%s\r\n",
		form.name, form.email, form.telephone, form.subject, form.message)
	body.Close()
	return message.Bytes()
}
