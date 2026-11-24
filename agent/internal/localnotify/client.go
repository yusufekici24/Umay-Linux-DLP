package localnotify

import (
	"bufio"
	"encoding/json"
	"net"
	"sync"
)

// Client daemon tarafı bağlantı.
type Client struct {
	c   net.Conn
	r   *bufio.Reader
	wmu sync.Mutex
}

func Dial(path string) (*Client, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	return &Client{c: c, r: bufio.NewReaderSize(c, 64<<10)}, nil
}

func (c *Client) Close() { _ = c.c.Close() }

// Recv bir sonraki ajan mesajını okur.
func (c *Client) Recv() (Msg, error) {
	var m Msg
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return m, err
	}
	_ = json.Unmarshal(line, &m)
	return m, nil
}

func (c *Client) Send(m Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.c.Write(append(b, '\n'))
	return err
}
