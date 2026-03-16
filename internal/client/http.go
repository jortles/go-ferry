package client

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// HTTPClient implements Mover over plain HTTP.
type HTTPClient struct {
	baseURL string
	c       *http.Client
}

func NewHTTPClient(addr string) *HTTPClient {
	return &HTTPClient{
		baseURL: "http://" + addr,
		c:       &http.Client{},
	}
}

// HTTPSClient implements Mover over HTTPS with certificate verification skipped.
type HTTPSClient struct {
	HTTPClient
}

func NewHTTPSClient(addr string) *HTTPSClient {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &HTTPSClient{HTTPClient{
		baseURL: "https://" + addr,
		c:       &http.Client{Transport: tr},
	}}
}

func (c *HTTPClient) Put(localPath, remoteName string) error {
	if remoteName == "" {
		remoteName = filepath.Base(localPath)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	stat, _ := f.Stat()
	req, err := http.NewRequest(http.MethodPut, c.baseURL+"/files/"+remoteName, f)
	if err != nil {
		return err
	}
	if stat != nil {
		req.ContentLength = stat.Size()
	}
	resp, err := c.c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return fmt.Errorf("server: %s", resp.Status)
	}
	return nil
}

func (c *HTTPClient) Get(remoteName, localDest string) error {
	if localDest == "" {
		localDest = remoteName
	}
	resp, err := c.c.Get(c.baseURL + "/files/" + remoteName)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("server: %s", resp.Status)
	}
	f, err := os.Create(localDest)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

func (c *HTTPClient) List() ([]string, error) {
	resp, err := c.c.Get(c.baseURL + "/files/")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("server: %s", resp.Status)
	}
	var names []string
	if err := json.NewDecoder(resp.Body).Decode(&names); err != nil {
		return nil, err
	}
	return names, nil
}

func (c *HTTPClient) Close() error { return nil }
