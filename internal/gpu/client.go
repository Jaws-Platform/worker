package gpu

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Client is the project-scoped private Worker protocol. Only the loopback
// transport is available in the offline execution milestone.
type Client struct{ Origin, Token string }

func (c Client) Call(ctx context.Context, project, id, action string, input, output any) error {
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || !api.Label.MatchString(project) || !api.Label.MatchString(id) || c.Token == "" {
		return fmt.Errorf("invalid Worker endpoint or identity")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.Origin+"/v1/projects/"+project+"/operations/"+id+"/"+action, bytes.NewReader(api.Bytes(input)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", api.Media)
	req.Header.Set("Accept", api.Media)
	req.Header.Set("Authorization", "Bearer "+c.Token)
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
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
