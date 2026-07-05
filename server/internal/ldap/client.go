package ldap

import (
	"crypto/tls"
	"fmt"
	"strings"

	gldap "github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
)

type Config struct {
	URL          string
	BindDN       string
	BindPassword string
	BaseDN       string
	UserFilter   string
	GroupFilter  string
	AttrUsername string
	AttrEmail    string
	AttrDisplay  string
	UseTLS       bool
}

type LDAPUser struct {
	Username    string
	Email       string
	DisplayName string
	DN          string
	Groups      []string
}

type Client struct {
	cfg Config
}

func New(cfg Config) *Client {
	return &Client{cfg: cfg}
}

func (c *Client) connect() (*gldap.Conn, error) {
	var conn *gldap.Conn
	var err error

	if c.cfg.UseTLS || strings.HasPrefix(c.cfg.URL, "ldaps://") {
		conn, err = gldap.DialURL(c.cfg.URL, gldap.DialWithTLSConfig(&tls.Config{
			InsecureSkipVerify: false,
			MinVersion:         tls.VersionTLS12,
		}))
	} else {
		conn, err = gldap.DialURL(c.cfg.URL)
	}
	if err != nil {
		return nil, fmt.Errorf("LDAP bağlantısı kurulamadı (%s): %w", c.cfg.URL, err)
	}

	if !strings.HasPrefix(c.cfg.URL, "ldaps://") && c.cfg.UseTLS {
		if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS başarısız: %w", err)
		}
	}

	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("LDAP bind başarısız: %w", err)
	}

	return conn, nil
}

func (c *Client) TestConnection() error {
	conn, err := c.connect()
	if err != nil {
		return err
	}
	conn.Close()
	log.Info().Str("url", c.cfg.URL).Msg("LDAP bağlantısı test başarılı")
	return nil
}

func (c *Client) SearchUser(username string) (*LDAPUser, error) {
	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	filter := strings.ReplaceAll(c.cfg.UserFilter, "%s", gldap.EscapeFilter(username))
	if filter == "" {
		filter = fmt.Sprintf("(%s=%s)", c.cfg.AttrUsername, gldap.EscapeFilter(username))
	}

	req := gldap.NewSearchRequest(
		c.cfg.BaseDN,
		gldap.ScopeWholeSubtree,
		gldap.NeverDerefAliases,
		0, 0, false,
		filter,
		[]string{"dn", c.cfg.AttrUsername, c.cfg.AttrEmail, c.cfg.AttrDisplay},
		nil,
	)

	result, err := conn.Search(req)
	if err != nil {
		return nil, fmt.Errorf("LDAP arama hatası: %w", err)
	}
	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("kullanıcı bulunamadı: %s", username)
	}

	entry := result.Entries[0]
	user := &LDAPUser{
		DN:          entry.DN,
		Username:    entry.GetAttributeValue(c.cfg.AttrUsername),
		Email:       entry.GetAttributeValue(c.cfg.AttrEmail),
		DisplayName: entry.GetAttributeValue(c.cfg.AttrDisplay),
	}

	user.Groups, _ = c.getUserGroups(conn, entry.DN)
	return user, nil
}

func (c *Client) AuthenticateUser(username, password string) (*LDAPUser, error) {
	if password == "" {
		return nil, fmt.Errorf("şifre boş olamaz")
	}

	user, err := c.SearchUser(username)
	if err != nil {
		return nil, err
	}

	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.Bind(user.DN, password); err != nil {
		return nil, fmt.Errorf("kimlik doğrulama başarısız")
	}

	return user, nil
}

func (c *Client) ListUsers(searchFilter string, limit int) ([]LDAPUser, error) {
	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	filter := c.cfg.UserFilter
	if filter == "" {
		filter = "(objectClass=person)"
	}
	if searchFilter != "" {
		filter = fmt.Sprintf("(&%s(|(%s=*%s*)(%s=*%s*)(%s=*%s*)))",
			filter,
			c.cfg.AttrUsername, gldap.EscapeFilter(searchFilter),
			c.cfg.AttrEmail, gldap.EscapeFilter(searchFilter),
			c.cfg.AttrDisplay, gldap.EscapeFilter(searchFilter),
		)
	}

	if limit <= 0 || limit > 500 {
		limit = 100
	}

	req := gldap.NewSearchRequest(
		c.cfg.BaseDN,
		gldap.ScopeWholeSubtree,
		gldap.NeverDerefAliases,
		limit, 0, false,
		filter,
		[]string{"dn", c.cfg.AttrUsername, c.cfg.AttrEmail, c.cfg.AttrDisplay},
		nil,
	)

	result, err := conn.Search(req)
	if err != nil {
		return nil, err
	}

	users := make([]LDAPUser, 0, len(result.Entries))
	for _, entry := range result.Entries {
		users = append(users, LDAPUser{
			DN:          entry.DN,
			Username:    entry.GetAttributeValue(c.cfg.AttrUsername),
			Email:       entry.GetAttributeValue(c.cfg.AttrEmail),
			DisplayName: entry.GetAttributeValue(c.cfg.AttrDisplay),
		})
	}
	return users, nil
}

func (c *Client) getUserGroups(conn *gldap.Conn, userDN string) ([]string, error) {
	filter := fmt.Sprintf("(&%s(member=%s))",
		c.cfg.GroupFilter, gldap.EscapeFilter(userDN))
	if c.cfg.GroupFilter == "" {
		filter = fmt.Sprintf("(member=%s)", gldap.EscapeFilter(userDN))
	}

	req := gldap.NewSearchRequest(
		c.cfg.BaseDN,
		gldap.ScopeWholeSubtree,
		gldap.NeverDerefAliases,
		0, 0, false,
		filter,
		[]string{"cn"},
		nil,
	)

	result, err := conn.Search(req)
	if err != nil {
		return nil, err
	}

	groups := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		groups = append(groups, entry.GetAttributeValue("cn"))
	}
	return groups, nil
}
