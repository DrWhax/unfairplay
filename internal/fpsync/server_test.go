package fpsync

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestThreeUServerPreservesSessionCookies(t *testing.T) {
	requests := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Method != http.MethodPost || request.Header.Get("User-Agent") != threeUUserAgent {
			t.Errorf("unexpected request metadata")
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || string(body) != "synthetic" {
			t.Errorf("request body = %q, %v", body, err)
		}
		header := make(http.Header)
		if requests == 1 {
			header.Set("Set-Cookie", "asi=1")
		} else if cookie, err := request.Cookie("asi"); err != nil || cookie.Value != "1" {
			t.Errorf("session cookie = %v, %v", cookie, err)
		}
		return &http.Response{
			StatusCode: http.StatusOK, Status: "200 OK", Header: header,
			Body: io.NopCloser(strings.NewReader("response")), Request: request,
		}, nil
	})

	client, err := newThreeUServer(discardedArtifacts{})
	if err != nil {
		t.Fatal(err)
	}
	client.client.Transport = transport
	for range 2 {
		response, err := client.post(context.Background(), "step", []byte("synthetic"))
		if err != nil || string(response) != "response" {
			t.Fatalf("post = %q, %v", response, err)
		}
	}
}

func TestThreeUServerBoundsResponse(t *testing.T) {
	client, err := newThreeUServer(discardedArtifacts{})
	if err != nil {
		t.Fatal(err)
	}
	client.client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header),
			Body: io.NopCloser(bytes.NewReader(make([]byte, maximumPackRegionBytes+13))), Request: request,
		}, nil
	})
	if _, err := client.post(context.Background(), "step", nil); err == nil {
		t.Fatal("oversized HTTP response was accepted")
	}
}
