package tunnel

import (
	"context"
	"crypto/tls"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"time"
)

type ProbeAction int

const (
	ProbeActionRetry ProbeAction = iota
	ProbeActionAccept
	ProbeActionAbort
)

type ProbeConfig struct {
	MaxRetries  int
	BaseDelay   time.Duration
	MaxDelay    time.Duration
	RetryCodes  map[int]struct{}
	AcceptCodes map[int]struct{}
	Timeout     time.Duration
	TLS         *tls.Config
}

func DefaultProbeConfig() ProbeConfig {
	return ProbeConfig{
		MaxRetries: 10,
		BaseDelay:  500 * time.Millisecond,
		MaxDelay:   30 * time.Second,
		RetryCodes: map[int]struct{}{
			http.StatusInternalServerError: {},
			http.StatusBadGateway:          {},
			http.StatusServiceUnavailable:  {},
			http.StatusGatewayTimeout:      {},
			http.StatusFound:               {},
			http.StatusMovedTemporarily:    {},
		},
		AcceptCodes: map[int]struct{}{
			http.StatusOK:               {},
			http.StatusMovedPermanently: {},
			http.StatusForbidden:        {},
			http.StatusSwitchingProtocols: {},
		},
		Timeout: 15 * time.Second,
		TLS:     &tls.Config{InsecureSkipVerify: true},
	}
}

func ClassifyHTTP(code int, cfg ProbeConfig) ProbeAction {
	if _, ok := cfg.AcceptCodes[code]; ok {
		return ProbeActionAccept
	}
	if _, ok := cfg.RetryCodes[code]; ok {
		return ProbeActionRetry
	}
	return ProbeActionAbort
}

func probeBackoff(attempt int, cfg ProbeConfig) time.Duration {
	delay := cfg.BaseDelay * time.Duration(1<<uint(attempt))
	if delay > cfg.MaxDelay {
		delay = cfg.MaxDelay
	}
	jitter := time.Duration(rand.Int63n(int64(delay) / 2))
	return delay + jitter
}

func DialHTTPProbe(network, address string, cfg ProbeConfig) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: cfg.Timeout}
	var lastErr error

	for attempt := 0; attempt < cfg.MaxRetries; attempt++ {
		var conn net.Conn
		var err error

		if cfg.TLS != nil {
			conn, err = tls.DialWithDialer(dialer, network, address, cfg.TLS)
		} else {
			conn, err = dialer.Dial(network, address)
		}
		if err != nil {
			lastErr = err
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		u := &url.URL{Scheme: "https", Host: address, Path: "/"}
		req, err := http.NewRequestWithContext(
			context.WithTimeout(context.Background(), cfg.Timeout),
			http.MethodGet,
			u.String(),
			nil,
		)
		if err != nil {
			conn.Close()
			lastErr = err
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}
		req.Host = address
		req.Header.Set("User-Agent", "DarkTunnel/1.0")

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
					return conn, nil
				},
				TLSClientConfig: cfg.TLS,
			},
			Timeout: cfg.Timeout,
		}

		resp, err := client.Do(req)
		if err != nil {
			conn.Close()
			lastErr = err
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		switch action := ClassifyHTTP(resp.StatusCode, cfg); action {
		case ProbeActionAccept:
			return conn, nil
		case ProbeActionRetry:
			conn.Close()
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		case ProbeActionAbort:
			conn.Close()
			return nil, &ProbeError{Code: resp.StatusCode, Message: "connection aborted by probe"}
		}
	}

	return nil, &ProbeError{Code: 0, Message: "max retries exceeded", Err: lastErr}
}

type ProbeError struct {
	Code    int
	Message string
	Err     error
}

func (e *ProbeError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *ProbeError) Unwrap() error { return e.Err }
