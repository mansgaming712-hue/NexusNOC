import { useEffect, useRef } from "react";
import { Symbol } from "../components/Brand";
import { usePrefersReducedMotion } from "../lib/hooks";

// Public landing page. Scrolling the hero collapses the full wordmark into the
// compact symbol that then lives in the sticky header. With reduced motion the
// header simply switches at a threshold, with no transform.
function jump(id: string) {
  document.getElementById(id)?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}

export function Landing({ demo }: { demo: boolean }) {
  const root = useRef<HTMLDivElement>(null);
  const reduced = usePrefersReducedMotion();
  useEffect(() => {
    const el = root.current;
    if (!el) return;
    let raf = 0;
    const update = () => {
      raf = 0;
      const h = Math.max(1, window.innerHeight * 0.55);
      let p = Math.min(1, Math.max(0, window.scrollY / h));
      if (reduced) p = p > 0.5 ? 1 : 0;
      el.style.setProperty("--p", p.toFixed(3));
    };
    const onScroll = () => {
      if (!raf) raf = window.requestAnimationFrame(update);
    };
    update();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
      if (raf) window.cancelAnimationFrame(raf);
    };
  }, [reduced]);

  return (
    <div className="landing" ref={root}>
      <nav className="l-nav" aria-label="Site">
        <a className="l-nav-mark" href="#/" aria-label="NexusNOC">
          <Symbol size={26} title="" />
          <span>NexusNOC</span>
        </a>
        <div className="spacer" />
        <button className="l-link hide-sm" onClick={() => jump("features")}>
          Features
        </button>
        <button className="l-link hide-sm" onClick={() => jump("honest")}>
          What it does not do
        </button>
        <button className="l-link hide-sm" onClick={() => jump("start")}>
          Quick start
        </button>
        <a className="btn" href="#/login">
          Sign in
        </a>
      </nav>

      <header className="l-hero">
        <h1 className="l-wordmark" aria-label="NexusNOC">
          <Symbol size={120} title="" />
          <span className="word" aria-hidden="true">
            N<span className="fade">exus</span>
            <span className="noc">N</span>
            <span className="fade noc">OC</span>
          </span>
        </h1>
        <p className="tagline">Open-source network observability for people who need to know where the packets went. Continuous MTR, real latency percentiles, honest SLAs and alerts that do not storm.</p>
        <div className="cta">
          <a className="btn l-btn-light" href="#/login">
            {demo ? "Open the live demo" : "Sign in"}
          </a>
          <button className="btn l-btn-dark" onClick={() => jump("start")}>
            Run it yourself
          </button>
        </div>
      </header>

      <section className="l-section" id="features">
        <h2>Built from the path up.</h2>
        <p className="lede">Every number on screen is a measurement this server made. When something was not measured, NexusNOC says so instead of drawing a flat line.</p>
        <div className="l-features">
          <div className="l-feature">
            <h3>Continuous MTR</h3>
            <p>Per-hop loss, latency, jitter and percentiles, ECMP responders, reverse DNS and ASN. Route changes are recorded with before and after.</p>
          </div>
          <div className="l-feature">
            <h3>Checks that explain themselves</h3>
            <p>ICMP, TCP, HTTP(S) with timing breakdown, TLS certificate expiry, DNS answers and NTP offset. Each result keeps its error.</p>
          </div>
          <div className="l-feature">
            <h3>Alerts without storms</h3>
            <p>Thresholds, sustained-duration rules and baseline anomalies, with dedupe, cooldown, dependencies, maintenance windows and recovery notices.</p>
          </div>
          <div className="l-feature">
            <h3>Incidents with a timeline</h3>
            <p>Acknowledge, assign, add notes and resolve. Notifications go to webhook, Slack, Discord, Teams, Telegram or email.</p>
          </div>
          <div className="l-feature">
            <h3>Honest SLA and ISP reports</h3>
            <p>Gaps count as unavailable, coverage is shown, and the ISP report lists its own limitations, like ICMP rate limiting at intermediate hops.</p>
          </div>
          <div className="l-feature">
            <h3>Secure by default</h3>
            <p>Argon2id, TOTP with recovery codes, RBAC and scoped API tokens, CSRF protection, audit log, encrypted channel secrets, and a destination policy against SSRF.</p>
          </div>
        </div>
      </section>

      <section className="l-section" id="honest">
        <h2>What it is, and what it is not yet.</h2>
        <p className="lede">NexusNOC is early. This is the current state, not a roadmap dressed up as features.</p>
        <div className="l-honest">
          <div>
            <h3>Works today</h3>
            <ul>
              <li>Single-node server with SQLite, tested with the race detector.</li>
              <li>Multi-tenant isolation, roles and API tokens.</li>
              <li>Prometheus metrics and an OpenAPI description.</li>
              <li>A demo lab that produces real measurements on loopback.</li>
            </ul>
          </div>
          <div>
            <h3>Not built yet</h3>
            <ul>
              <li>SNMP, flow analytics, BGP feeds and streaming telemetry.</li>
              <li>Distributed agents and high availability.</li>
              <li>Topology maps and Kubernetes monitoring.</li>
              <li>Validation on carrier-scale networks.</li>
            </ul>
          </div>
        </div>
      </section>

      <section className="l-section" id="start">
        <h2>One command to start.</h2>
        <p className="lede">Docker Compose builds the image and starts the server on port 8080. Open it and create the first administrator.</p>
        <div className="l-code">docker compose up -d --build</div>
        <p className="lede">To try it with the demo lab instead:</p>
        <div className="l-code">docker compose --profile demo up -d --build</div>
      </section>

      <footer className="l-foot">
        <span>NexusNOC · Apache-2.0</span>
        <a href="/api/v1/openapi.json">OpenAPI</a>
        <a href="#/login">Sign in</a>
      </footer>
    </div>
  );
}
