package snmp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Set NEXUSNOC_TEST_SNMPD to an absolute Net-SNMP agent binary to enable.
// The isolated agent has a generated credential, loopback-only access and a private state directory.
func TestNetSNMP(t *testing.T) {
	bin := os.Getenv("NEXUSNOC_TEST_SNMPD")
	if bin == "" {
		t.Skip("set NEXUSNOC_TEST_SNMPD for the loopback integration")
	}
	runAgent := func(t *testing.T, version string) {
		tmp := t.TempDir()
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port := sock.LocalAddr().(*net.UDPAddr).Port
		sock.Close()
		gen := func() string {
			b := make([]byte, 18)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			return hex.EncodeToString(b)
		}
		cred := Credential{Version: version}
		conf := fmt.Sprintf("agentaddress udp:127.0.0.1:%d\nsysName NexusNOC-loopback\n", port)
		fixture, err := filepath.Abs("testdata/lldp_agent.py")
		if err != nil {
			t.Fatal(err)
		}
		conf += fmt.Sprintf("pass_persist .1.0.8802.1.1.2 /usr/bin/python3 %s\n", fixture)
		conf += fmt.Sprintf("pass_persist .1.3.6.1.4.1.9.9.23 /usr/bin/python3 %s cdp\n", fixture)
		if version == "2c" {
			cred.Community = gen()
			conf += "rocommunity " + cred.Community + " 127.0.0.1\n"
		} else {
			cred.User = "nocfixture"
			cred.Auth = gen()
			cred.Privacy = gen()
			conf += "createUser " + cred.User + " SHA-256 " + cred.Auth + " AES " + cred.Privacy + "\nrouser " + cred.User + " priv\n"
		}
		path := filepath.Join(tmp, "agent.conf")
		if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "-f", "-Lo", "-C", "-c", path, "-p", filepath.Join(tmp, "agent.pid"))
		cmd.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+tmp, "SNMPCONFPATH="+tmp, "HOME="+tmp, "MIBS=")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		defer func() { _ = cmd.Process.Kill(); <-exited }()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c := Config{Name: "loopback", Address: "127.0.0.1", Port: uint16(port), Timeout: 1}
		for _, mode := range []string{"bulk", "next"} {
			c.WalkMode = mode
			var snap Snapshot
			var err error
			for ctx.Err() == nil {
				select {
				case <-exited:
					t.Fatal("isolated snmpd exited before a successful poll")
				case <-time.After(150 * time.Millisecond):
				}
				snap, err = Poll(ctx, c, cred, func() bool { return true })
				if err == nil {
					break
				}
			}
			if err != nil || snap.Name != "NexusNOC-loopback" || snap.Uptime == nil || len(snap.Interfaces) == 0 {
				t.Fatalf("v%s %s observation failed (%v), interfaces %d", version, mode, err, len(snap.Interfaces))
			}
			if len(snap.Neighbors) != 1 || snap.Neighbors[0].Name != "Fixture neighbor" || snap.Neighbors[0].LocalPort != 2 || snap.Neighbors[0].ChassisID != hex.EncodeToString([]byte("fixture-chassis")) {
				t.Fatalf("LLDP fixture row missing in %s walk: %v", mode, snap.Neighbors)
			}
			if len(snap.CDP) != 1 || snap.CDP[0].IfIndex != 1 || snap.CDP[0].Name != "Fixture CDP peer" || snap.CDP[0].Port != "Gi0/1" {
				t.Fatal("CDP fixture unavailable", snap.CDP)
			}
			count := 0
			for _, r := range snap.Interfaces {
				if r.In != nil && r.Out != nil {
					count++
				}
			}
			if count == 0 {
				t.Fatal("agent returned no interface octets")
			}
			if snap.Health == nil || (snap.Health.CPU == nil && len(snap.Health.RAM) == 0) {
				t.Fatal("missing host-resource observations on Net-SNMP")
			}
			t.Logf("HOST-RESOURCES-MIB: %d processors, %d RAM pools", snap.Health.Processors, len(snap.Health.RAM))
			t.Logf("v%s %s read %d interfaces, %d with octet counters", version, mode, len(snap.Interfaces), count)
		}
	}
	versions := os.Getenv("NEXUSNOC_TEST_SNMP_VERSIONS")
	if versions == "" {
		versions = "2c,3"
	}
	for _, v := range strings.Split(versions, ",") {
		if v != "2c" && v != "3" {
			t.Fatal("invalid test version")
		}
		t.Run("v"+v, func(t *testing.T) { runAgent(t, v) })
	}
}
func TestMalformedAndDeadline(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		_, client, err := sock.ReadFromUDP(buf)
		if err == nil {
			_, _ = sock.WriteToUDP([]byte{1, 2, 3}, client)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	_, err = Poll(ctx, Config{Name: "fixture", Address: "127.0.0.1", Port: uint16(sock.LocalAddr().(*net.UDPAddr).Port)}, Credential{Version: "2c", Community: strconv.Itoa(sock.LocalAddr().(*net.UDPAddr).Port)}, func() bool { return true })
	if err == nil {
		t.Fatal("malformed response accepted")
	}
	sock.Close()
	<-done
}

func TestSilentAgentDeadline(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Poll(ctx, Config{Name: "silent", Address: "127.0.0.1", Port: uint16(sock.LocalAddr().(*net.UDPAddr).Port), Timeout: 5, Retries: 2}, Credential{Version: "2c", Community: "local-only"}, func() bool { return true })
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatal("silent agent exceeded poll deadline")
	}
}
