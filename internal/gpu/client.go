package gpu

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Only PrivateClient can select certificate authentication.
type Client struct {
	Origin, Token string
	secure        *tls.Config
}

func PrivateClient(origin, ca, cert, key string) (Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host || u.User != nil {
		return Client{}, fmt.Errorf("invalid private GPU origin")
	}
	pem, err := os.ReadFile(ca)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return Client{}, fmt.Errorf("invalid GPU CA")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return Client{}, fmt.Errorf("invalid GPU client certificate")
	}
	return Client{Origin: origin, secure: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}}, nil
}

func (c Client) Call(ctx context.Context, project, id, action string, input, output any) error {
	u, err := url.Parse(c.Origin)
	if err != nil || u.Hostname() == "" || u.User != nil || c.Origin != u.Scheme+"://"+u.Host ||
		c.secure == nil && (u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || c.Token == "") ||
		c.secure != nil && (u.Scheme != "https" || c.Token != "") ||
		!api.Label.MatchString(project) || !api.Label.MatchString(id) || (action != "claim" && action != "confirm" && action != "report") {
		return fmt.Errorf("invalid Worker endpoint or identity")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.Origin+"/v1/projects/"+project+"/operations/"+id+"/"+action, bytes.NewReader(api.Bytes(input)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", api.Media)
	req.Header.Set("Accept", api.Media)
	if c.secure == nil {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, TLSClientConfig: c.secure, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 && (action == "claim" || action == "report") {
		return nil
	}
	if resp.StatusCode != 200 || output == nil {
		return fmt.Errorf("GPU %s returned %d", action, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if err != nil {
		return err
	}
	return api.Decode(b, output)
}
