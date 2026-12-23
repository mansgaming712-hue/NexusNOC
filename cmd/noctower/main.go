// Command noctower runs the NocTower network observability server.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/agent"
	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/api"
	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/backup"
	"github.com/mansgaming712-hue/noctower/internal/config"
	"github.com/mansgaming712-hue/noctower/internal/demo"
	"github.com/mansgaming712-hue/noctower/internal/enrich"
	"github.com/mansgaming712-hue/noctower/internal/ha"
	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/monitor"
	"github.com/mansgaming712-hue/noctower/internal/mtr"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/ticket"
	"github.com/mansgaming712-hue/noctower/internal/version"
	"github.com/mansgaming712-hue/noctower/web"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "version", "--version", "-v":
		fmt.Printf("noctower %s (%s, %s)\n", version.Version, version.Commit, version.Date)
	case "healthcheck":
		err = healthcheck("/healthz")
	case "readinesscheck":
		err = healthcheck("/readyz")
	case "agent":
		err = runAgent()
	case "migrate":
		err = migrate()
	case "backup":
		err = runBackup(os.Args[2:])
	case "restore":
		err = runRestore(os.Args[2:])
	case "reset-password":
		err = resetPassword(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "noctower:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`Usage: noctower [command]

Commands:
  serve            run the server (default)
  agent            run a remote probe agent (see docs/agent-deployment.md)
  migrate          apply database migrations and exit
  backup           create an AES-256-GCM encrypted snapshot archive: backup -out noctower.bak
  restore          restore an encrypted snapshot archive: restore -in noctower.bak [-force]
  reset-password   set a user's password: reset-password -email user@example.com (reads the new password from NOCTOWER_NEW_PASSWORD)
  healthcheck      exit 0 if the local server answers /healthz (for container health checks)
  readinesscheck   exit 0 if the local server answers /readyz
  version          print the version

Configuration is read from NOCTOWER_* environment variables; see docs/configuration.md.`)
}

func logger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}

func openStore(ctx context.Context, cfg *config.Config, log *slog.Logger) (*store.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	dbPath, legacy := config.ResolveDBPath(cfg.DataDir)
	if legacy && log != nil {
		log.Warn("using legacy nexusnoc.db in data directory; existing data preserved", "path", dbPath)
	}
	return store.Open(ctx, dbPath)
}

func warnDeprecatedEnv(log *slog.Logger, names []string) {
	for _, old := range names {
		next := config.NewPrefix + old[len(config.LegacyPrefix):]
		log.Warn("deprecated environment variable; rename to "+next, "old", old, "new", next)
	}
}

func migrate() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logger(cfg.LogLevel)
	warnDeprecatedEnv(log, cfg.DeprecatedEnv)
	st, err := openStore(context.Background(), cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	v, _ := st.SchemaVersion(context.Background())
	fmt.Println("schema version", v)
	return nil
}

func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	out := fs.String("out", "", "output encrypted archive path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("need -out <path>")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if _, err := cfg.EnsureSecret(); err != nil {
		return err
	}
	box, err := secret.New(cfg.SecretKey)
	if err != nil {
		return err
	}
	log := logger(cfg.LogLevel)
	warnDeprecatedEnv(log, cfg.DeprecatedEnv)
	st, err := openStore(context.Background(), cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	m, err := backup.Create(context.Background(), st.DB, box, *out)
	if err != nil {
		return err
	}
	fmt.Printf("encrypted backup written to %s (schema %d, %d bytes db)\n", *out, m.SchemaVersion, m.DBSize)
	return nil
}

func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	in := fs.String("in", "", "input encrypted archive path")
	force := fs.Bool("force", false, "overwrite existing database file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("need -in <path>")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if _, err := cfg.EnsureSecret(); err != nil {
		return err
	}
	box, err := secret.New(cfg.SecretKey)
	if err != nil {
		return err
	}
	m, err := backup.Restore(context.Background(), box, *in, cfg.DataDir, *force)
	if err != nil {
		return err
	}
	fmt.Printf("restored noctower.db into %s (version %s, schema %d)\n", cfg.DataDir, m.Version, m.SchemaVersion)
	return nil
}

func resetPassword(args []string) error {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	email := fs.String("email", "", "user email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw, legacyPW := config.LookupEnv("NOCTOWER_NEW_PASSWORD")
	if legacyPW {
		fmt.Fprintln(os.Stderr, "noctower: warning: NEXUSNOC_NEW_PASSWORD is deprecated; use NOCTOWER_NEW_PASSWORD")
	}
	if *email == "" || pw == "" {
		return errors.New("need -email and NOCTOWER_NEW_PASSWORD")
	}
	if err := auth.PasswordPolicy(pw, *email); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logger(cfg.LogLevel)
	warnDeprecatedEnv(log, cfg.DeprecatedEnv)
	ctx := context.Background()
	st, err := openStore(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.UserByEmail(ctx, *email)
	if err != nil {
		return errors.New("user not found")
	}
	h, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, u, h, ""); err != nil {
		return err
	}
	_ = st.Audit(ctx, store.AuditEntry{TenantID: u.TenantID, UserID: u.ID, Actor: "cli", Action: "auth.password_reset", Target: "user:" + strconv.FormatInt(u.ID, 10)})
	fmt.Println("password updated; existing sessions were signed out")
	return nil
}

func healthcheck(path string) error {
	addr, _ := config.LookupEnv("NOCTOWER_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	pubURL, _ := config.LookupEnv("NOCTOWER_PUBLIC_URL")
	t, err := config.WebTransport(pubURL)
	if err != nil {
		return err
	}
	cfg, err := t.ProbeTLS()
	if err != nil {
		return err
	}
	scheme := "http"
	if cfg != nil {
		scheme = "https"
	}
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(scheme + "://" + net.JoinHostPort(host, port) + path) // #nosec G704 -- operator-configured local listener

	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func canRawICMP() bool {
	t, err := mtr.NewICMPTracer(false)
	if err != nil {
		return false
	}
	_ = t.Close()
	return true
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	webTLS, err := cfg.Transport.ServerTLS()
	if err != nil {
		return fmt.Errorf("configuring HTTPS: %w", err)
	}
	log := logger(cfg.LogLevel)
	warnDeprecatedEnv(log, cfg.DeprecatedEnv)
	generated, err := cfg.EnsureSecret()
	if err != nil {
		return err
	}
	if advice := cfg.Transport.PlainHTTPAdvice(cfg.Addr, cfg.PublicURL); advice != "" {
		log.Warn(advice)
	}
	if generated {
		log.Warn("no NOCTOWER_SECRET_KEY set; generated one and stored it in the data directory. Back it up: encrypted channel credentials and MFA seeds cannot be read without it.", "file", cfg.SecretKeyFile)
	}
	// A snapshot copy or partial download that an earlier run stopped in the middle of is a whole database on disk.
	if err := ha.RemoveStale(cfg.DataDir); err != nil {
		log.Warn("high availability: removing leftover snapshot files", "error", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	haRole, err := startHA(ctx, cfg, webTLS, log)
	if err != nil || ctx.Err() != nil {
		return err
	}

	st, err := openStore(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	box, err := secret.New(cfg.SecretKey)
	if err != nil {
		return err
	}
	pol, err := policy.New(policy.Config{Allow: cfg.Allow, Deny: cfg.Deny, AllowLoopback: cfg.AllowLoopback, AllowLinkLocal: cfg.AllowLinkLocal})
	if err != nil {
		return err
	}
	policyFor := func(int64) *policy.Policy { return pol }
	if cfg.Demo {
		lab := &demo.Lab{Log: log}
		if err := lab.Start(ctx); err != nil {
			return err
		}
		defer lab.Close()
		demoPW, legacyDemoPW := config.LookupEnv("NOCTOWER_DEMO_PASSWORD")
		if legacyDemoPW {
			log.Warn("deprecated environment variable; rename to NOCTOWER_DEMO_PASSWORD", "old", "NEXUSNOC_DEMO_PASSWORD", "new", "NOCTOWER_DEMO_PASSWORD")
		}
		pw, err := demo.Seed(ctx, st, demoPW, true)
		if err != nil {
			return err
		}
		demoEmail := demo.DemoEmail
		demoUser, err := st.UserByEmail(ctx, demo.DemoEmail)
		if err != nil {
			demoUser, err = st.UserByEmail(ctx, demo.LegacyDemoEmail)
			if err != nil {
				return err
			}
			demoEmail = demo.LegacyDemoEmail
		}
		if pw != "" && demoPW == "" {
			log.Warn("DEMO MODE: demo tenant created", "email", demoEmail, "password", pw)
		} else {
			log.Warn("DEMO MODE: demo tenant active", "email", demoEmail)
		}
		// Only the demo tenant may probe the loopback lab.
		demoPol, err := policy.New(policy.Config{Allow: cfg.Allow, Deny: cfg.Deny, AllowLoopback: true, AllowLinkLocal: cfg.AllowLinkLocal})
		if err != nil {
			return err
		}
		demoTenant := demoUser.TenantID
		policyFor = func(t int64) *policy.Policy {
			if t == demoTenant {
				return demoPol
			}
			return pol
		}
	}

	// Per-tenant target scopes (set by a super admin) narrow the policy above.
	scopes := policy.NewRegistry(policyFor)
	tenants, err := st.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		if err := scopes.Set(t.ID, t.TargetAllow); err != nil {
			return fmt.Errorf("tenant %d target scope: %w", t.ID, err)
		}
	}
	policyFor = scopes.For

	// Background workers run on their own context, cancelled only after the
	// HTTP server has stopped, so what it accepts while draining (agent
	// results, alerts) is still written and delivered.
	wctx, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	h := hub.New()
	sender := &notify.Sender{Policy: pol, Timeout: 10 * time.Second, SMTPInsecure: cfg.SMTPInsecure}
	queue := alert.NewQueue(wctx, st, box, sender, 4)
	queue.PolicyFor = policyFor
	engine := alert.New(st, queue, h)
	engine.Demo = cfg.Demo
	engine.CorrelationWindow = cfg.CorrelationWindow
	tickets := &ticket.Worker{Store: st, Box: box, Policy: pol, PolicyFor: policyFor, AllowHTTP: cfg.Tickets.AllowHTTP,
		Env: ticket.EnvCredentials{JiraURL: cfg.Tickets.JiraURL, JiraUser: cfg.Tickets.JiraUser, JiraToken: cfg.Tickets.JiraToken,
			ServiceNowURL: cfg.Tickets.ServiceNowURL, ServiceNowUser: cfg.Tickets.ServiceNowUser,
			ServiceNowPassword: cfg.Tickets.ServiceNowPassword, ServiceNowToken: cfg.Tickets.ServiceNowToken},
		CorrelationKey: ticket.InstallationKey(cfg.SecretKey), PublicURL: cfg.PublicURL, Demo: cfg.Demo, Log: log, Retention: cfg.AggRetention}
	tickets.Start(wctx, 4)
	engine.Hook = tickets
	sched := monitor.New(st, pol, engine, h, log, cfg.Workers)
	sched.PolicyFor = policyFor
	sched.RawRetention, sched.AggRetention = cfg.RawRetention, cfg.AggRetention
	runner := monitor.NewMTRRunner(st, pol, h, enrich.New(cfg.ASNLookup))
	runner.PolicyFor = policyFor
	raw := canRawICMP()
	if !raw {
		log.Warn(monitor.PermissionHint + "; MTR targets will show an error until it is granted")
	}

	srv := api.New(&api.Server{Cfg: cfg, Store: st, Box: box, Policy: pol, PolicyFor: policyFor, Scopes: scopes, Hub: h, Sched: sched, MTR: runner,
		Alerts: engine, Queue: queue, Tickets: tickets, Log: log, Static: web.FS(), RawSocket: raw, HARole: haRole})
	var fenced error
	if haRole == ha.RolePrimary {
		go ha.Fence(ctx, ha.Client(10*time.Second), cfg.HAPeer, cfg.HAToken, cfg.HACheck, func(p ha.Status) {
			fenced = fmt.Errorf("high availability: the standby has taken over (%s); stopping so only one node is active. Copy its data before starting this node again", p.Role)
			log.Error(fenced.Error())
			stop()
		})
	}
	srv.SNMP.Observe = engine.ObserveSNMP
	srv.SNMP.Forget = engine.ForgetSNMP
	httpSrv := &http.Server{TLSConfig: webTLS, Addr: cfg.Addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	httpSrv.RegisterOnShutdown(srv.CloseStreams)

	syslogConn, trapConn, err := listenDeviceEvents(cfg, log)
	if err != nil {
		return err
	}
	flowConns, err := listenFlows(cfg, log)
	if err != nil {
		for _, c := range []net.PacketConn{syslogConn, trapConn} {
			if c != nil {
				_ = c.Close()
			}
		}
		return err
	}
	// Every background worker reports on done when it has stopped; shutdown waits for all of them.
	done := make(chan struct{}, 16)
	workers := 0
	start := func(run func()) {
		workers++
		go func() { run(); done <- struct{}{} }()
	}
	start(func() { srv.Watches.Run(wctx, func(err error) { log.Error("routing watch worker", "error", err) }) })
	start(func() { srv.SNMP.Run(wctx) })
	start(func() { sched.Run(wctx) })
	start(func() { runner.Run(wctx) })
	start(func() { srv.Scans.Run(wctx) })
	start(func() { srv.DevLog.Run(wctx, syslogConn, trapConn) })
	start(func() { srv.Flows.Run(wctx, flowConns) })
	start(func() { engine.RunCorrelation(wctx) })
	start(func() { engine.RunEscalations(wctx) })
	start(func() { srv.RunReportSchedules(wctx) })
	start(func() { srv.ConfigBackups.Run(wctx) })
	start(func() { srv.RunCapacityAlerts(wctx) })
	errc := make(chan error, 1)
	go func() {
		log.Info("NocTower listening", "addr", cfg.Addr, "transport", cfg.Transport.Mode, "version", version.Version, "demo", cfg.Demo, "ui", web.FS() != nil)
		var err error
		if webTLS != nil {
			err = httpSrv.ListenAndServeTLS("", "")
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	var serveErr error
	select {
	case serveErr = <-errc:
		stop()
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(sctx)
	// Only now stop the workers: the scheduler flushes every sample it
	// accepted, including results agents sent while the server drained.
	stopWorkers()
	for range workers {
		<-done
	}
	queue.Wait()
	tickets.Wait()
	if serveErr != nil {
		return serveErr
	}
	if fenced != nil {
		return fenced
	}
	return nil
}

// runAgent runs a remote probe agent. Configuration:
//
//	NOCTOWER_AGENT_SERVER  server URL (https://; http only for loopback)
//	NOCTOWER_AGENT_TOKEN   one-time enrolment token, needed on first start only
//	NOCTOWER_AGENT_STATE   state directory (credential and result buffer)
//
// The agent's own destination policy uses the same NOCTOWER_ALLOW_CIDRS,
// NOCTOWER_DENY_CIDRS, NOCTOWER_ALLOW_LOOPBACK and NOCTOWER_ALLOW_LINK_LOCAL
// variables as the server.
func runAgent() error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	warnDeprecatedEnv(log, cfg.DeprecatedEnv)
	pol, err := policy.New(policy.Config{Allow: cfg.Allow, Deny: cfg.Deny, AllowLoopback: cfg.AllowLoopback, AllowLinkLocal: cfg.AllowLinkLocal})
	if err != nil {
		return err
	}
	state, legacyState := config.LookupEnv("NOCTOWER_AGENT_STATE")
	if legacyState {
		log.Warn("deprecated environment variable; rename to NOCTOWER_AGENT_STATE", "old", "NEXUSNOC_AGENT_STATE", "new", "NOCTOWER_AGENT_STATE")
	}
	if state == "" {
		var legacyDir bool
		state, legacyDir = config.ResolveAgentStateDir()
		if legacyDir {
			log.Warn("using legacy nexusnoc-agent state directory; enrolment preserved", "path", state)
		}
	}
	serverURL, legacySrv := config.LookupEnv("NOCTOWER_AGENT_SERVER")
	if legacySrv {
		log.Warn("deprecated environment variable; rename to NOCTOWER_AGENT_SERVER", "old", "NEXUSNOC_AGENT_SERVER", "new", "NOCTOWER_AGENT_SERVER")
	}
	enrollToken, legacyTok := config.LookupEnv("NOCTOWER_AGENT_TOKEN")
	if legacyTok {
		log.Warn("deprecated environment variable; rename to NOCTOWER_AGENT_TOKEN", "old", "NEXUSNOC_AGENT_TOKEN", "new", "NOCTOWER_AGENT_TOKEN")
	}
	a, err := agent.New(agent.Config{
		Server: serverURL, StateDir: state, EnrollToken: enrollToken,
		Policy: pol, Version: version.Version, Log: log,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("agent starting", "version", version.Version, "server", serverURL)
	return a.Run(ctx)
}

// startHA runs the high-availability role before the server starts. A primary
// refuses to start while its peer is active. A standby stays passive, pulling
// snapshots, until it decides to take over; it then returns "promoted" and the
// caller starts the full server on the latest snapshot.
func startHA(ctx context.Context, cfg *config.Config, webTLS *tls.Config, log *slog.Logger) (string, error) {
	if cfg.HARole == "" {
		return "", nil
	}
	if err := ha.CheckPeerURL(cfg.HAPeer); err != nil {
		return "", err
	}
	client := ha.Client(10 * time.Second)
	if cfg.HARole == ha.RolePrimary {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		p, err := ha.PeerStatus(cctx, client, cfg.HAPeer, cfg.HAToken)
		cancel()
		if err == nil && p.Active {
			return "", errors.New("high availability: the peer is active (it took over); copy its data directory here, or start this node as the standby")
		}
		return ha.RolePrimary, nil
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return "", err
	}
	passive := &http.Server{TLSConfig: webTLS, Addr: cfg.Addr, Handler: ha.StandbyHandler(cfg.HAToken), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		var err error
		if webTLS != nil {
			err = passive.ListenAndServeTLS("", "")
		} else {
			err = passive.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("standby listener", "error", err)
		}
	}()
	log.Warn("high availability: running as standby", "peer", cfg.HAPeer)
	dbPath, legacy := config.ResolveDBPath(cfg.DataDir)
	if legacy {
		log.Warn("using legacy nexusnoc.db in data directory; existing data preserved", "path", dbPath)
	}
	sb := &ha.Standby{Peer: cfg.HAPeer, Token: cfg.HAToken, DBPath: dbPath, Sync: cfg.HASync, Check: cfg.HACheck,
		FailAfter: cfg.HAFailAfter, Client: ha.Client(30 * time.Minute), Log: log}
	err := sb.Run(ctx)
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = passive.Shutdown(sctx)
	cancel()
	if err != nil {
		return "", nil // shutting down
	}
	log.Warn("high availability: primary unreachable; taking over with the latest snapshot")
	return ha.RolePromoted, nil
}

// listenFlows opens the optional UDP listeners for NetFlow, IPFIX and sFlow.
// Each listener accepts all four formats.
func listenFlows(cfg *config.Config, log *slog.Logger) ([]net.PacketConn, error) {
	var conns []net.PacketConn
	for _, addr := range cfg.FlowListen {
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			for _, o := range conns {
				_ = o.Close()
			}
			return nil, fmt.Errorf("flow listener %s: %w", addr, err)
		}
		if u, ok := c.(*net.UDPConn); ok {
			// Exporters send in bursts at the end of each active timeout.
			_ = u.SetReadBuffer(4 << 20)
		}
		log.Info("flow listener", "addr", c.LocalAddr().String())
		conns = append(conns, c)
	}
	return conns, nil
}

// listenDeviceEvents opens the optional UDP listeners for syslog and SNMP
// traps. Either may be nil.
func listenDeviceEvents(cfg *config.Config, log *slog.Logger) (syslog, trap net.PacketConn, err error) {
	if cfg.SyslogAddr != "" {
		if syslog, err = net.ListenPacket("udp", cfg.SyslogAddr); err != nil {
			return nil, nil, fmt.Errorf("syslog listener: %w", err)
		}
		log.Info("syslog listener", "addr", syslog.LocalAddr().String())
	}
	if cfg.TrapAddr != "" {
		if trap, err = net.ListenPacket("udp", cfg.TrapAddr); err != nil {
			if syslog != nil {
				_ = syslog.Close()
			}
			return nil, nil, fmt.Errorf("SNMP trap listener: %w", err)
		}
		log.Info("SNMP trap listener", "addr", trap.LocalAddr().String())
	}
	return syslog, trap, nil
}
