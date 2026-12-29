// Package speedtest measures download throughput through the active tunnel.
package speedtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// defaultURLs are tried in order; Cloudflare's speed endpoint first.
var defaultURLs = []string{
	"https://speed.cloudflare.com/__down?bytes=100000000",
	"https://proof.ovh.net/files/100Mb.dat",
}

const minUsefulBytes = 512 * 1024

// DownloadDefault measures download throughput in Mbps. It tries a few known
// speed-test URLs and accepts the first transfer that delivers enough data
// within its time slice.
func DownloadDefault(parent context.Context) (float64, int64, error) {
	var lastErr error
	for i, u := range defaultURLs {
		d := 6 * time.Second
		if i > 0 {
			d = 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(parent, d)
		mbps, n, err := Download(ctx, u)
		cancel()
		if n >= minUsefulBytes {
			return mbps, n, nil
		}
		if err != nil {
			lastErr = err
		}
		if parent.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("测速服务器无响应或数据量不足")
	}
	return 0, 0, lastErr
}

// Download fetches url and returns throughput in Mbps along with bytes read.
// Partial transfers still report throughput so a context timeout after enough
// data gives a valid measurement.
func Download(ctx context.Context, url string) (float64, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "AmneziaWGSplit/0.1")
	req.Header.Set("Cache-Control", "no-cache")

	tr := &http.Transport{
		Proxy:                 nil, // never route measurements through an env proxy
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	client := &http.Client{Transport: tr}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, fmt.Errorf("测速服务器返回 HTTP %d", resp.StatusCode)
	}
	n, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 512<<20))
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}
	mbps := float64(n) * 8 / elapsed / 1e6
	if n == 0 && copyErr != nil {
		return 0, 0, copyErr
	}
	return mbps, n, nil
}
