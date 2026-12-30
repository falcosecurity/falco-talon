package smtp

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	sasl "github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/falcosecurity/falco-talon/utils"
)

func TestNewPayloadTextFormatIncludesPlainTextBody(t *testing.T) {
	parameters = &Parameters{
		From:   "falco@example.com",
		To:     "user@example.com",
		Format: Text,
	}

	payload, err := NewPayload(utils.LogLine{
		Status:       utils.SuccessStr,
		Message:      "action completed",
		Rule:         "Terminal shell in container",
		Action:       "notify",
		TraceID:      "trace-123",
		Objects:      map[string]string{"Pod": "nginx"},
		Error:        "sample error",
		Result:       "sample result",
		Output:       "sample output",
		OutputTarget: "local:file",
	})
	if err != nil {
		t.Fatalf("NewPayload returned error: %v", err)
	}

	if payload.Body == "" {
		t.Fatal("expected text payload body to be populated")
	}

	for _, part := range []string{
		"Subject: [falco-talon][success][action completed]",
		"From: falco@example.com",
		"To: user@example.com",
		"Status: success",
		"Rule: Terminal shell in container",
		"Action: notify",
		"Pod: nginx",
		"Trace ID: trace-123",
	} {
		if !strings.Contains(payload.Body, part) {
			t.Fatalf("expected payload body to contain %q, got:\n%s", part, payload.Body)
		}
	}
}

func TestNewPayloadSubjectHeader(t *testing.T) {
	previous := parameters
	t.Cleanup(func() { parameters = previous })

	for _, format := range []string{"html", "", Text} {
		t.Run("format="+format, func(t *testing.T) {
			parameters = &Parameters{Format: format}
			payload, err := NewPayload(utils.LogLine{Status: utils.SuccessStr, Message: "action completed"})
			if err != nil {
				t.Fatal(err)
			}
			msg, err := mail.ReadMessage(strings.NewReader(payload.Body))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := msg.Header.Get("Subject"), "[falco-talon][success][action completed]"; got != want {
				t.Errorf("Subject = %q, want %q", got, want)
			}
			if format != Text {
				mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
				if err != nil {
					t.Fatalf("ParseMediaType: %v", err)
				}
				if mediaType != "multipart/alternative" {
					t.Fatalf("mediaType = %q, want multipart/alternative", mediaType)
				}
				mr := multipart.NewReader(msg.Body, params["boundary"])
				var contentTypes []string
				for {
					part, err := mr.NextPart()
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatalf("NextPart: %v", err)
					}
					if _, err = io.ReadAll(part); err != nil {
						t.Fatalf("ReadAll: %v", err)
					}
					ct, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
					if err != nil {
						t.Fatalf("part ParseMediaType: %v", err)
					}
					contentTypes = append(contentTypes, ct)
				}
				if len(contentTypes) != 2 || contentTypes[0] != "text/plain" || contentTypes[1] != "text/html" {
					t.Errorf("parts = %v, want [text/plain text/html]", contentTypes)
				}
			}
		})
	}
}

type testSMTPBackend struct {
	logoutCalled chan struct{}
	wantUser     string
	wantPass     string
	from         string
	data         string
	to           []string
	mu           sync.Mutex
	requireAuth  bool
	authed       bool
}

func (b *testSMTPBackend) NewSession(_ *gosmtp.Conn) (gosmtp.Session, error) {
	if b.requireAuth {
		return &testSMTPAuthSession{testSMTPSession: testSMTPSession{backend: b}}, nil
	}
	return &testSMTPSession{backend: b}, nil
}

type testSMTPSession struct {
	backend *testSMTPBackend
}

func (s *testSMTPSession) Mail(from string, _ *gosmtp.MailOptions) error {
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	s.backend.from = from
	return nil
}

func (s *testSMTPSession) Rcpt(to string, _ *gosmtp.RcptOptions) error {
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	s.backend.to = append(s.backend.to, to)
	return nil
}

func (s *testSMTPSession) Data(r io.Reader) error {
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		return err
	}
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	s.backend.data = buf.String()
	return nil
}

func (s *testSMTPSession) Reset() {}

func (s *testSMTPSession) Logout() error {
	select {
	case <-s.backend.logoutCalled:
	default:
		close(s.backend.logoutCalled)
	}
	return nil
}

type testSMTPAuthSession struct {
	testSMTPSession
}

func (s *testSMTPAuthSession) AuthMechanisms() []string {
	return []string{sasl.Plain}
}

func (s *testSMTPAuthSession) Auth(mech string) (sasl.Server, error) {
	if mech != sasl.Plain {
		return nil, errors.New("unsupported mechanism")
	}
	return sasl.NewPlainServer(func(_, username, password string) error {
		s.backend.mu.Lock()
		defer s.backend.mu.Unlock()
		if username != s.backend.wantUser || password != s.backend.wantPass {
			return errors.New("invalid credentials")
		}
		s.backend.authed = true
		return nil
	}), nil
}

func startTestSMTPServer(t *testing.T, backend *testSMTPBackend) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := gosmtp.NewServer(backend)
	srv.AllowInsecureAuth = true
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func TestSendWithoutAuth(t *testing.T) {
	previous := parameters
	t.Cleanup(func() { parameters = previous })

	backend := &testSMTPBackend{logoutCalled: make(chan struct{})}
	addr := startTestSMTPServer(t, backend)

	parameters = &Parameters{
		HostPort: addr,
		From:     "falco@example.com",
		To:       "user@example.com, other@example.com",
	}

	if err := Send(Payload{Body: "Subject: test\r\n\r\nhello"}); err != nil {
		t.Fatalf("Send without auth returned error: %v", err)
	}

	select {
	case <-backend.logoutCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected SMTP client to close connection after Send")
	}

	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.from != "falco@example.com" {
		t.Errorf("from = %q, want %q", backend.from, "falco@example.com")
	}
	if len(backend.to) != 2 || backend.to[0] != "user@example.com" || backend.to[1] != "other@example.com" {
		t.Errorf("to = %v, want [user@example.com other@example.com]", backend.to)
	}
	if !strings.Contains(backend.data, "hello") {
		t.Errorf("data = %q, want body containing %q", backend.data, "hello")
	}
}

func TestSendWithAuth(t *testing.T) {
	previous := parameters
	t.Cleanup(func() { parameters = previous })

	backend := &testSMTPBackend{
		requireAuth:  true,
		wantUser:     "smtp-user",
		wantPass:     "smtp-pass",
		logoutCalled: make(chan struct{}),
	}
	addr := startTestSMTPServer(t, backend)

	parameters = &Parameters{
		HostPort: addr,
		User:     "smtp-user",
		Password: "smtp-pass",
		From:     "falco@example.com",
		To:       "user@example.com",
	}

	if err := Send(Payload{Body: "Subject: auth\r\n\r\nhello auth"}); err != nil {
		t.Fatalf("Send with auth returned error: %v", err)
	}

	select {
	case <-backend.logoutCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected SMTP client to close connection after Send")
	}

	backend.mu.Lock()
	defer backend.mu.Unlock()
	if !backend.authed {
		t.Error("expected SMTP AUTH to be performed when credentials are configured")
	}
	if !strings.Contains(backend.data, "hello auth") {
		t.Errorf("data = %q, want body containing %q", backend.data, "hello auth")
	}
}

func TestNewPayloadTextFormatHasMimeHeaders(t *testing.T) {
	previous := parameters
	t.Cleanup(func() { parameters = previous })

	parameters = &Parameters{
		From:   "falco@example.com",
		To:     "user@example.com",
		Format: Text,
	}

	payload, err := NewPayload(utils.LogLine{
		Status:  utils.SuccessStr,
		Message: "action completed",
	})
	if err != nil {
		t.Fatalf("NewPayload returned error: %v", err)
	}

	msg, err := mail.ReadMessage(strings.NewReader(payload.Body))
	if err != nil {
		t.Fatalf("reading the message: %v", err)
	}

	if msg.Header.Get("MIME-Version") == "" {
		t.Error("expected the message to carry a MIME-Version header")
	}

	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("parsing the Content-Type: %v", err)
	}
	if mediaType != "text/plain" {
		t.Errorf("media type = %q, want %q", mediaType, "text/plain")
	}
	if params["charset"] != "UTF-8" {
		t.Errorf("charset = %q, want %q", params["charset"], "UTF-8")
	}

	body, err := io.ReadAll(msg.Body)
	if err != nil {
		t.Fatalf("reading the body: %v", err)
	}
	// the headers are closed by a single empty line, so the rendered template
	// starts the body instead of being pushed down by a stray one
	if !strings.HasPrefix(string(body), "Status: success") {
		t.Errorf("body = %q, want it to start with the rendered template", string(body))
	}
}

func TestNewPayloadMultipartPartsStartWithTheirBody(t *testing.T) {
	previous := parameters
	t.Cleanup(func() { parameters = previous })

	parameters = &Parameters{Format: "html"}

	payload, err := NewPayload(utils.LogLine{
		Status:  utils.SuccessStr,
		Message: "action completed",
	})
	if err != nil {
		t.Fatalf("NewPayload returned error: %v", err)
	}

	msg, err := mail.ReadMessage(strings.NewReader(payload.Body))
	if err != nil {
		t.Fatalf("reading the message: %v", err)
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("parsing the Content-Type: %v", err)
	}

	part, err := multipart.NewReader(msg.Body, params["boundary"]).NextPart()
	if err != nil {
		t.Fatalf("reading the first part: %v", err)
	}
	body, err := io.ReadAll(part)
	if err != nil {
		t.Fatalf("reading the body of the first part: %v", err)
	}

	// the part headers are closed by a single empty line, so the rendered
	// template starts the body instead of being pushed down by a stray one
	if !strings.HasPrefix(string(body), "Status: success") {
		t.Errorf("text/plain part = %q, want it to start with the rendered template", string(body))
	}
}
