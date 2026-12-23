// Package cfgbackup pulls read-only running configurations from enrolled
// network devices over SSH, seals both credentials and stored snapshots with
// AES-256-GCM, keeps bounded version history, computes unified diffs, and
// alerts when a configuration changes.
package cfgbackup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mansgaming712-hue/noctower/internal/policy"
)

// DefaultCommand is used when no command is configured.
const DefaultCommand = "show running-config"

// DefaultMaxBytes caps one pulled configuration size (4 MiB).
const DefaultMaxBytes = 4 << 20

var safeCommandRe = regexp.MustCompile(`^[A-Za-z0-9 _./:-]{1,120}$`)

// ErrHostKeyMismatch indicates the remote SSH host key changed from its pinned fingerprint.
var ErrHostKeyMismatch = errors.New("SSH host key fingerprint mismatch (possible MITM or re-key)")

// Credential holds read-only SSH authentication material. Never serialized to API responses.
type Credential struct {
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`
	PrivateKeyPEM string `json:"private_key_pem,omitempty"`
	HostKeySHA256 string `json:"host_key_sha256,omitempty"`
}

// Validate checks credential fields.
func (c Credential) Validate() error {
	if strings.TrimSpace(c.Username) == "" || len(c.Username) > 128 || strings.ContainsAny(c.Username, "\x00\r\n") {
		return errors.New("username is required (max 128 characters)")
	}
	if c.Password == "" && c.PrivateKeyPEM == "" {
		return errors.New("password or private_key_pem is required")
	}
	if c.PrivateKeyPEM != "" {
		if _, err := ssh.ParsePrivateKey([]byte(c.PrivateKeyPEM)); err != nil {
			return fmt.Errorf("invalid private_key_pem: %w", err)
		}
	}
	if c.HostKeySHA256 != "" && !strings.HasPrefix(c.HostKeySHA256, "SHA256:") {
		return errors.New("host_key_sha256 must start with SHA256:")
	}
	return nil
}

// ValidateCommand checks that the backup command is safe single-line text without shell metacharacters.
func ValidateCommand(cmd string) error {
	cmd = strings.TrimSpace(cmd)
	if !safeCommandRe.MatchString(cmd) {
		return errors.New("command must be 1-120 safe characters (letters, digits, space, _ . / : -)")
	}
	return nil
}

// Pull connects to addr:port through the destination policy, verifies (or TOFU-captures)
// the SSH host key fingerprint, runs command, and returns the config output and host key fingerprint.
func Pull(ctx context.Context, pol *policy.Policy, addr string, port uint16, cred Credential, command string, maxBytes int) (configText, hostKeyFP string, err error) {
	if pol == nil {
		return "", "", errors.New("destination policy is required")
	}
	if port == 0 {
		port = 22
	}
	if command == "" {
		command = DefaultCommand
	}
	if err := ValidateCommand(command); err != nil {
		return "", "", err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, addr)
	if err != nil || len(ips) == 0 {
		return "", "", fmt.Errorf("resolve host: %w", err)
	}
	for _, ip := range ips {
		if err := pol.Check(ip.IP); err != nil {
			return "", "", err
		}
	}

	var auths []ssh.AuthMethod
	if cred.PrivateKeyPEM != "" {
		signer, err := ssh.ParsePrivateKey([]byte(cred.PrivateKeyPEM))
		if err != nil {
			return "", "", fmt.Errorf("parse private key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if cred.Password != "" {
		auths = append(auths, ssh.Password(cred.Password))
	}
	if len(auths) == 0 {
		return "", "", errors.New("no SSH auth method configured")
	}

	var seenFP string
	cfg := &ssh.ClientConfig{
		User:    cred.Username,
		Auth:    auths,
		Timeout: 15 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			seenFP = fp
			if cred.HostKeySHA256 != "" && fp != cred.HostKeySHA256 {
				return fmt.Errorf("%w: got %s, want %s", ErrHostKeyMismatch, fp, cred.HostKeySHA256)
			}
			return nil
		},
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second, Control: pol.Control}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].IP.String(), strconv.Itoa(int(port))))
	if err != nil {
		return "", "", err
	}
	defer rawConn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
	}

	cc, chans, reqs, err := ssh.NewClientConn(rawConn, net.JoinHostPort(addr, strconv.Itoa(int(port))), cfg)
	if err != nil {
		return "", seenFP, err
	}
	cl := ssh.NewClient(cc, chans, reqs)
	defer cl.Close()

	sess, err := cl.NewSession()
	if err != nil {
		return "", seenFP, err
	}
	defer sess.Close()

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return "", seenFP, err
	}
	if err := sess.Start(command); err != nil {
		return "", seenFP, err
	}
	var buf bytes.Buffer
	_, copyErr := io.Copy(&buf, io.LimitReader(stdout, int64(maxBytes)+1))
	waitErr := sess.Wait()
	if copyErr != nil {
		return "", seenFP, copyErr
	}
	if buf.Len() > maxBytes {
		return "", seenFP, fmt.Errorf("config output exceeded %d bytes", maxBytes)
	}
	if waitErr != nil && buf.Len() == 0 {
		return "", seenFP, waitErr
	}
	return buf.String(), seenFP, nil
}
