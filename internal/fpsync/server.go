package fpsync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"time"
)

const (
	threeUEndpoint  = "https://a2-s.3u.com?pc_vs=9.01.010"
	threeUUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

type threeUServer struct {
	endpoint  string
	client    *http.Client
	artifacts artifactSink
}

func newThreeUServer(artifacts artifactSink) (*threeUServer, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create 3u cookie jar: %w", err)
	}
	return &threeUServer{
		endpoint:  threeUEndpoint,
		client:    &http.Client{Timeout: 15 * time.Second, Jar: jar},
		artifacts: artifacts,
	}, nil
}

func (s *threeUServer) post(ctx context.Context, label string, body []byte) ([]byte, error) {
	if err := s.artifacts.save(label+"_request.bin", body); err != nil {
		return nil, fmt.Errorf("save private %s request: %w", label, err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create %s request: %w", label, err)
	}
	request.Header.Set("Expect", "")
	request.Header.Set("User-Agent", threeUUserAgent)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "*/*")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("post %s to 3u: %w", label, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maximumPackRegionBytes+13))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", label, err)
	}
	if len(data) > maximumPackRegionBytes+12 {
		return nil, fmt.Errorf("%s response has more than %d bytes", label, maximumPackRegionBytes+12)
	}
	if err := s.artifacts.save(label+"_response.bin", data); err != nil {
		return nil, fmt.Errorf("save private %s response: %w", label, err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("3u %s returned HTTP %s", label, response.Status)
	}
	return data, nil
}
