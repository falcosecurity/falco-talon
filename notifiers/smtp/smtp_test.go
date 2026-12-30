package smtp

import (
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"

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
					if _, err := io.ReadAll(part); err != nil {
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
