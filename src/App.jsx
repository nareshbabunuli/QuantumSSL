import { useState, useEffect, useRef } from 'react';
import {
  DAILY_LIMIT,
  OID_MLDSA65,
  OID_MLKEM768,
  cleanDomain,
  pem,
  downloadFile,
  hex,
  fetchWithTimeout,
  getVmBase,
  saveVmBase,
  vmFetch,
  pkcs8Seed,
  localDateKey,
  loadGenState,
  saveGenState,
  formatCountdown,
  buildInstallPack,
  deriveVerification,
} from './pqc.js';

function CopyButton({ text, label = 'Copy' }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef(null);

  useEffect(() => () => clearTimeout(timerRef.current), []);

  function handleCopy() {
    if (navigator.clipboard) navigator.clipboard.writeText(text);
    setCopied(true);
    clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setCopied(false), 1400);
  }

  return (
    <button type="button" className="btn secondary small" onClick={handleCopy}>
      {copied ? 'Copied ✓' : label}
    </button>
  );
}

function ProviderAccordion({ title, badge, children }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`provider${open ? ' open' : ''}`}>
      <button type="button" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <span>{title} <span className="pill">{badge}</span></span>
        <span>{open ? '−' : '＋'}</span>
      </button>
      <div className="details">{children}</div>
    </div>
  );
}

export default function App() {
  const [domainInput, setDomainInput] = useState('example.com');
  const domain = cleanDomain(domainInput);

  const [vmBase, setVmBase] = useState(getVmBase);
  const [vmInput, setVmInput] = useState(getVmBase);
  const [heroVmStatus, setHeroVmStatus] = useState(null);
  const [footerStatus, setFooterStatus] = useState('Live checks via crt.sh and the VM engineering server · Keys generated in your browser');

  const [genState, setGenState] = useState(loadGenState);
  const [countdown, setCountdown] = useState(formatCountdown);
  const [genStatus, setGenStatus] = useState('Nothing generated yet.');
  const [generated, setGenerated] = useState(null);
  const [checklistDeploy, setChecklistDeploy] = useState('No keys generated yet in this session — generate a key set in the Key and certificate workflow section and this row updates.');

  const [scanStatus, setScanStatus] = useState({ text: 'Waiting for a domain check.', cls: '' });
  const [httpsLine, setHttpsLine] = useState('');
  const [vmLine, setVmLine] = useState('');
  const [scan, setScan] = useState({
    hasRun: false,
    checkedDomain: 'example.com',
    checkedAt: '',
    ct: null,
    ctErr: null,
    vm: null,
    vmErr: null,
  });

  const verifyPanelRef = useRef(null);
  const genOutputRef = useRef(null);
  const limitBoxRef = useRef(null);

  const remaining = Math.max(0, DAILY_LIMIT - genState.count);
  const limitReached = genState.count >= DAILY_LIMIT;

  useEffect(() => {
    let active = true;
    setHeroVmStatus(null);
    vmFetch('/health', vmBase, 5000)
      .then((r) => {
        if (!r.ok) throw new Error(`health endpoint returned ${r.status}`);
        return r.text();
      })
      .then(() => {
        if (!active) return;
        setHeroVmStatus(`Engineering server: /health answered live (${vmBase}) — the /verify handshake probe is available to this browser.`);
        setFooterStatus('Live checks via crt.sh and the VM engineering server (answered) · Keys generated in your browser');
      })
      .catch((e) => {
        if (!active) return;
        setHeroVmStatus(`Engineering server: /health did not answer from ${vmBase} (${e.message}) — update the VM tunnel URL below if it rotated. Certificate checks via crt.sh still run live.`);
        setFooterStatus('Live checks via crt.sh · VM engineering server did not answer from this browser · Keys generated in your browser');
      });
    return () => { active = false; };
  }, [vmBase]);

  function handleVmConnect() {
    const saved = saveVmBase(vmInput);
    setVmInput(saved);
    setVmBase(saved);
  }

  useEffect(() => {
    if (!limitReached) return;
    setCountdown(formatCountdown());
    const id = setInterval(() => {
      const today = localDateKey(new Date());
      setGenState((prev) => {
        if (prev.date !== today) {
          const reset = { date: today, count: 0 };
          saveGenState(reset);
          return reset;
        }
        return prev;
      });
      setCountdown(formatCountdown());
    }, 1000);
    return () => clearInterval(id);
  }, [limitReached]);

  function syncTodayState() {
    const today = localDateKey(new Date());
    if (genState.date !== today) {
      const reset = { date: today, count: 0 };
      saveGenState(reset);
      setGenState(reset);
      return reset;
    }
    return genState;
  }

  function handleGenerate() {
    const current = syncTodayState();
    if (current.count >= DAILY_LIMIT) {
      setGenStatus(`Daily limit reached — you have generated ${DAILY_LIMIT} key sets today. Please come again tomorrow.`);
      limitBoxRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      return;
    }

    setGenStatus(`Generating ML-DSA-65 and ML-KEM-768 keys for ${domain}…`);
    try {
      const dsaSeed = new Uint8Array(32);
      crypto.getRandomValues(dsaSeed);
      const kemSeed = new Uint8Array(64);
      crypto.getRandomValues(kemSeed);
      const serial = new Uint8Array(16);
      crypto.getRandomValues(serial);

      const dsaKey = pkcs8Seed(OID_MLDSA65, dsaSeed);
      const kemKey = pkcs8Seed(OID_MLKEM768, kemSeed);
      const now = new Date();
      const exp = new Date(now.getTime() + 5475 * 24 * 3600 * 1000);
      const nextCount = current.count + 1;
      const updated = { date: current.date, count: nextCount };

      saveGenState(updated);
      setGenState(updated);

      setGenerated({
        domain,
        privPem: pem('PRIVATE KEY', dsaKey),
        kemPem: pem('PRIVATE KEY', kemKey),
        serial: hex(serial, ':').toUpperCase(),
        validity: `${now.toISOString().slice(0, 10)} to ${exp.toISOString().slice(0, 10)} (15 years)`,
        fingerprint: '—',
        pack: buildInstallPack(domain),
      });

      crypto.subtle.digest('SHA-256', dsaKey).then((h) => {
        const fp = hex(new Uint8Array(h), ':').toUpperCase();
        setGenerated((prev) => (prev ? { ...prev, fingerprint: fp } : prev));
      });

      setChecklistDeploy(`Key set generated for ${domain} at ${new Date().toLocaleTimeString()} — sign the certificate with the install pack, then deploy via a provider in the Deployment compatibility section.`);
      setGenStatus(
        `Generated full PQC keys for ${domain}: ML-DSA-65 certificate key + ML-KEM-768 key. Download them now — they are not stored anywhere.${
          nextCount >= DAILY_LIMIT ? ` That was key generation ${DAILY_LIMIT} of ${DAILY_LIMIT} today — please come again tomorrow.` : ''
        }`
      );
      setTimeout(() => genOutputRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 0);
    } catch (e) {
      setGenStatus(`Generation failed in this browser: ${e.message}`);
    }
  }

  function runCheck() {
    const d = cleanDomain(domainInput);
    const valid = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(d);
    if (!valid) {
      setScanStatus({ text: 'Enter a valid hostname, for example example.com.', cls: 'bad' });
      return;
    }

    setScanStatus({ text: `Checking ${d} live — certificate from crt.sh, handshake from the VM /verify endpoint…`, cls: '' });
    setHttpsLine(`Contacting https://${d} …`);
    setVmLine(`VM engineering server: trying its /verify endpoint at ${vmBase}/verify — reachable from this browser only while the connection to the VM (port 8082) is open.`);
    setScan({
      hasRun: true,
      checkedDomain: d,
      checkedAt: new Date().toLocaleTimeString(),
      ct: null,
      ctErr: null,
      vm: null,
      vmErr: null,
    });

    const live = { ct: null, vm: null };
    const t0 = Date.now();

    const httpsCheck = fetchWithTimeout(`https://${d}`, { mode: 'no-cors', cache: 'no-store' }, 12000)
      .then(() => {
        const ms = Date.now() - t0;
        setHttpsLine(`HTTPS endpoint: https://${d} answered in about ${ms} ms, so a TLS connection completed from this browser. The browser does not reveal that handshake's version, group or cipher to a web page — those fields below come from the VM verify endpoint or stay labelled as not checked live.`);
      })
      .catch(() => {
        setHttpsLine(`HTTPS endpoint: this browser could not complete a request to https://${d}. The certificate record below is from the public transparency logs.`);
      });

    const ctCheck = fetchWithTimeout(`https://crt.sh/?q=${encodeURIComponent(d)}&output=json`, {}, 15000)
      .then((r) => {
        if (!r.ok) throw new Error(`crt.sh returned ${r.status}`);
        return r.json();
      })
      .then((rows) => {
        if (rows && rows.length) {
          rows.sort((a, b) => (b.not_before || '').localeCompare(a.not_before || ''));
          live.ct = rows[0];
          setScan((prev) => ({ ...prev, ct: rows[0], checkedAt: new Date().toLocaleTimeString() }));
        } else {
          setScan((prev) => ({ ...prev, ctErr: `no certificates found in the Certificate Transparency logs for ${d}` }));
        }
      })
      .catch((e) => {
        setScan((prev) => ({ ...prev, ctErr: e.message }));
      });

    const vmCheck = vmFetch(`/verify?domain=${encodeURIComponent(d)}`, vmBase, 8000)
      .then((r) => {
        if (!r.ok) throw new Error(`VM verify endpoint returned ${r.status}`);
        return r.text();
      })
      .then((text) => {
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch (e) {
          parsed = {};
          const grp = text.match(/X25519MLKEM768|MLKEM768|ML-KEM-768|X25519|secp256r1|secp384r1/i);
          if (grp) parsed.negotiated_group = grp[0];
          const tls = text.match(/TLS\s?v?1\.[23]/i);
          if (tls) parsed.tls_version = tls[0].replace(/\s+/g, '');
          const sig = text.match(/ML-DSA-65|ML-DSA-44|ML-DSA-87|SLH-DSA|ECDSA|RSA/i);
          if (sig) parsed.signature_algorithm = sig[0];
          if (/hybrid/i.test(text)) parsed.classification = 'Hybrid';
          else if (/full pqc/i.test(text)) parsed.classification = 'Full PQC';
          else if (/classical/i.test(text)) parsed.classification = 'Classical';
        }
        live.vm = parsed;
        setVmLine('VM engineering server: /verify answered — the fields marked as VM data in the table below were checked live by the server just now.');
        setScan((prev) => ({ ...prev, vm: parsed, checkedAt: new Date().toLocaleTimeString() }));
      })
      .catch((e) => {
        setVmLine(`VM engineering server: /verify did not answer from this browser (${e.message}) — it is only reachable while the connection to the VM (port 8082) is open. Handshake fields below are therefore labelled as not checked live; use the SSL Labs link or the openssl command under the table.`);
        setScan((prev) => ({ ...prev, vmErr: e.message }));
      });

    Promise.all([httpsCheck, ctCheck, vmCheck]).then(() => {
      const parts = [
        live.ct ? 'certificate from crt.sh' : 'crt.sh did not answer',
        live.vm ? 'handshake from VM /verify' : 'VM /verify did not answer',
      ];
      setScanStatus({
        text: `Check finished for ${d}: ${parts.join(' · ')}. Full results in the Live TLS verification section.`,
        cls: live.ct || live.vm ? 'ok' : 'bad',
      });
      verifyPanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }

  const v = deriveVerification(scan);
  const sclientCmd = `openssl s_client -connect ${domain}:443 -groups X25519MLKEM768`;
  const installCmd = `sudo install -m 644 ${domain}.crt /etc/ssl/${domain}.crt\nsudo install -m 600 ${domain}.mldsa65.key /etc/ssl/${domain}.mldsa65.key`;
  const nginxCmd = `ssl_certificate     /etc/ssl/${domain}.crt;\nssl_certificate_key /etc/ssl/${domain}.mldsa65.key;\nssl_protocols TLSv1.3;\nssl_ecdh_curve MLKEM768:X25519MLKEM768;`;
  const apacheCmd = `<VirtualHost *:443>\n  ServerName ${domain}\n  SSLEngine on\n  SSLCertificateFile /etc/ssl/${domain}.crt\n  SSLCertificateKeyFile /etc/ssl/${domain}.mldsa65.key\n  SSLProtocol -all +TLSv1.3\n  SSLOpenSSLConfCmd Groups MLKEM768:X25519MLKEM768\n</VirtualHost>`;

  return (
    <div className="shell">
      <header className="top">
        <div className="brand"><span className="mark">⌁</span> Quantum SSL</div>
        <div className="topnote">Post-quantum TLS toolkit · Preview</div>
      </header>

      <section className="hero">
        <div className="eyebrow">Prepare your infrastructure for the post-quantum era</div>
        <h1>Understand your domain’s<br />post-quantum readiness.</h1>
        <p>Generate standards-based PQC keys, prepare certificate deployments, and verify the algorithms your server actually negotiates. Certificate authentication and TLS key exchange are assessed separately.</p>
        <p className="small muted" style={{ marginTop: 14 }}>
          {heroVmStatus || <>Engineering server: checking its <code>/health</code> endpoint…</>}
        </p>
        <div className="domain-row" style={{ maxWidth: 560, margin: '12px auto 0' }}>
          <div className="domain-wrap">
            <input
              aria-label="VM backend URL"
              value={vmInput}
              onChange={(e) => setVmInput(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleVmConnect(); } }}
              spellCheck={false}
              placeholder="https://xxxx.trycloudflare.com or http://127.0.0.1:8082"
              style={{ height: 42 }}
            />
          </div>
          <button className="btn secondary small" type="button" onClick={handleVmConnect}>Connect VM</button>
        </div>
      </section>

      <section className="panel">
        <div className="section-head">
          <div><h2>Check a domain</h2><p>Start with a hostname you control.</p></div>
          <span className="step">01 / DOMAIN</span>
        </div>
        <div className="domain-row">
          <div className="domain-wrap">
            <label htmlFor="domain">DOMAIN NAME</label>
            <input
              id="domain"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); runCheck(); } }}
              autoComplete="off"
              spellCheck={false}
              inputMode="url"
              placeholder="yourdomain.com"
            />
          </div>
          <button className="btn" type="button" onClick={runCheck}>Check domain</button>
        </div>
        <p className="helper">Enter a hostname only, without a URL path. The live certificate and TLS handshake are checked by real sources, described below.</p>
        <div className="notice">
          <span className="symbol">ⓘ</span>
          <div>
            <strong>This check is live — and honest about its sources.</strong>
            The certificate is validated from the public Certificate Transparency logs at crt.sh, fetched by this page when you run the check. The handshake (TLS version, negotiated group, cipher) can only be read by a server-side probe, so it comes from the VM engineering server's <code>/verify</code> endpoint on port 8082 when that answers. When a source does not answer, its fields are labelled “did not answer” in the Live TLS verification section — no result is ever filled in by guesswork.
          </div>
        </div>
        <div className="statusline">
          <span className={`dot${scanStatus.cls ? ` ${scanStatus.cls}` : ''}`}></span>
          <span>{scanStatus.text}</span>
        </div>
      </section>

      <section className="panel">
        <div className="section-head">
          <div><h2>Cryptographic profile</h2><p>Standardised post-quantum algorithms and their distinct roles. The status under each algorithm updates live from your domain check.</p></div>
          <span className="step">02 / ALGORITHMS</span>
        </div>
        <div className="grid">
          <article className="tile">
            <div className="k">Certificate authentication</div>
            <h3>ML-DSA-65</h3>
            <p>Digital signature algorithm defined by NIST FIPS 204. Used to sign certificates and verify identity.</p>
            <span className="tag">Signature · FIPS 204</span><br />
            <span className={`tag${v.tiles.dsa.cls ? ` ${v.tiles.dsa.cls}` : ''}`}>{v.tiles.dsa.text}</span>
          </article>
          <article className="tile">
            <div className="k">TLS key establishment</div>
            <h3>ML-KEM-768</h3>
            <p>Key-encapsulation mechanism defined by NIST FIPS 203. Used to establish shared TLS secrets, not to sign certificates.</p>
            <span className="tag">Key establishment · FIPS 203</span><br />
            <span className={`tag${v.tiles.kem.cls ? ` ${v.tiles.kem.cls}` : ''}`}>{v.tiles.kem.text}</span>
          </article>
          <article className="tile">
            <div className="k">Alternative signatures</div>
            <h3>SLH-DSA</h3>
            <p>Hash-based digital signature standard defined by NIST FIPS 205. An alternative certificate-signature family.</p>
            <span className="tag">Signature · FIPS 205</span><br />
            <span className={`tag${v.tiles.slh.cls ? ` ${v.tiles.slh.cls}` : ''}`}>{v.tiles.slh.text}</span>
          </article>
        </div>
        <div className="notice">
          <span className="symbol">!</span>
          <div>
            <strong>Do not confuse pure PQC with hybrid key exchange.</strong>
            <code>X25519MLKEM768</code> combines classical X25519 with post-quantum ML-KEM-768. It is hybrid, not pure PQC. A pure-PQC certificate signature and a pure-PQC key exchange are separate deployment capabilities.
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="section-head">
          <div><h2>Key and certificate workflow</h2><p>Real ML-DSA-65 and ML-KEM-768 key material, generated in your browser from cryptographic randomness — never placeholder bytes. The signed certificate is then made with OpenSSL 3.5+ using the install pack.</p></div>
          <span className="step">03 / GENERATION</span>
        </div>
        <div className="two">
          <div className="subpanel">
            <h3>Generate key material</h3>
            <p>Create valid ML-DSA-65 and ML-KEM-768 key pairs in the seed-only PKCS#8 form OpenSSL 3.5 writes. Keys are generated on this device and never leave it; download them immediately — they are not stored anywhere.</p>
            <span className="tag">Ready — in-browser generation</span>
          </div>
          <div className="subpanel">
            <h3>Issue or prepare a certificate</h3>
            <p>Create a CSR and issue through a configured CA, or create a private-CA certificate for controlled environments. Public browser trust is not implied. The install pack below contains the exact OpenSSL 3.5+ commands for {domain}.</p>
            <span className="tag">OpenSSL 3.5+ signing workflow</span>
          </div>
        </div>
        <div className="btnrow">
          <button className="btn" type="button" disabled={limitReached} onClick={handleGenerate}>
            Generate PQC keys for {domain}
          </button>
        </div>
        <div className="statusline">
          <span className="dot"></span>
          <span>{genStatus}</span>
        </div>
        <p className="helper">{remaining} of {DAILY_LIMIT} key generations remaining today.</p>
        <p className="helper">For unlimited certificates contact <a href="mailto:Nareshbabunuli@replanzo.com">Nareshbabunuli@replanzo.com</a></p>

        {limitReached && (
          <div ref={limitBoxRef} className="limitbox" role="status">
            <p><strong>You've reached today's limit of {DAILY_LIMIT} key generations.</strong></p>
            <p>Please come again tomorrow — you can generate again in:</p>
            <div className="countdown">{countdown}</div>
            <p className="countdown-label" style={{ marginTop: 6 }}>Hours &nbsp;·&nbsp; Minutes &nbsp;·&nbsp; Seconds</p>
            <p className="small" style={{ margin: '8px 0 0' }}>The limit resets at midnight.</p>
            <p style={{ margin: '10px 0 0' }}>For unlimited certificates contact <a href="mailto:Nareshbabunuli@replanzo.com">Nareshbabunuli@replanzo.com</a></p>
          </div>
        )}

        {generated && (
          <div ref={genOutputRef}>
            <h3 className="sub">Your full PQC keys for {generated.domain} — keys only, not a signed certificate</h3>
            <p className="muted small">Download these now — they are not stored anywhere. Keep the private keys secret and never email them. The ML-DSA-65 key is in the seed-only PKCS#8 form OpenSSL 3.5 uses; the install pack turns it into the signed certificate.</p>
            <table className="table">
              <tbody>
                <tr><th>Classification</th><td><strong>Full PQC</strong> — no classical algorithms</td></tr>
                <tr><th>Certificate signature algorithm</th><td>ML-DSA-65 (NIST FIPS 204) — the algorithm of the key below; it becomes the certificate's signature when you sign the certificate using the install pack</td></tr>
                <tr><th>TLS key exchange</th><td>ML-KEM-768 (NIST FIPS 203)</td></tr>
                <tr><th>Domain</th><td>{generated.domain} <span className="small muted">— becomes the CN / SAN of the certificate when you sign it</span></td></tr>
                <tr><th>Key-set identifier</th><td><code>{generated.serial}</code> <span className="small muted">— a random ID generated with these keys so you can tell key sets apart. It is <strong>not</strong> a certificate serial number: no certificate exists until you sign one with OpenSSL, and that certificate gets its own serial then.</span></td></tr>
                <tr><th>Suggested validity window</th><td>{generated.validity} <span className="small muted">— not a certificate validity period. It is the <code>-days 5475</code> window the signing command will stamp on the certificate at the moment you create it.</span></td></tr>
                <tr><th>SHA-256 fingerprint of the ML-DSA-65 private key</th><td><code style={{ wordBreak: 'break-all' }}>{generated.fingerprint}</code> <span className="small muted">— fingerprint of the ML-DSA-65 key file below, so you can confirm the key you downloaded is this one. It is not a certificate fingerprint.</span></td></tr>
              </tbody>
            </table>
            <div className="two">
              <div>
                <label className="flabel">ML-DSA-65 private key (.key) — keep secret</label>
                <textarea value={generated.privPem} readOnly />
                <div className="btnrow">
                  <CopyButton text={generated.privPem} />
                  <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.mldsa65.key`, generated.privPem)}>Download .key</button>
                </div>
              </div>
              <div>
                <label className="flabel">ML-KEM-768 private key (.key) — keep secret</label>
                <textarea value={generated.kemPem} readOnly />
                <div className="btnrow">
                  <CopyButton text={generated.kemPem} />
                  <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.mlkem768.key`, generated.kemPem)}>Download .key</button>
                </div>
              </div>
            </div>
            <label className="flabel">Install pack — commands &amp; config for {generated.domain}</label>
            <textarea value={generated.pack} readOnly style={{ minHeight: 190 }} />
            <div className="btnrow">
              <CopyButton text={generated.pack} />
              <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}-pqc-install-pack.txt`, generated.pack)}>Download install pack</button>
            </div>
          </div>
        )}

        <p className="helper">A private-CA or self-signed ML-DSA certificate is not automatically trusted by public browsers. Public CA issuance and platform trust must be verified independently.</p>
      </section>

      <section className="panel" ref={verifyPanelRef}>
        <div className="section-head">
          <div><h2>Live TLS verification</h2><p>Separate certificate properties from the negotiated TLS connection. Every value below names the live source it came from — or says the source did not answer.</p></div>
          <span className="step">04 / VERIFY</span>
        </div>
        <div className="two">
          <div className="subpanel">
            <h3>Certificate inspection</h3>
            <p>Issuer, subject alternative names, validity, public-key algorithm, signature algorithm, chain validation, and trust status.</p>
            <p style={{ marginTop: 8 }}>
              <span className={`pill${v.certSourcePill.cls ? ` ${v.certSourcePill.cls}` : ''}`}>{v.certSourcePill.text}</span>
            </p>
          </div>
          <div className="subpanel">
            <h3>Handshake inspection</h3>
            <p>TLS version, negotiated key-exchange group, cipher suite, and whether the key exchange is classical, hybrid, or pure post-quantum.</p>
            <p style={{ marginTop: 8 }}>
              <span className={`pill${v.hsSourcePill.cls ? ` ${v.hsSourcePill.cls}` : ''}`}>{v.hsSourcePill.text}</span>
            </p>
          </div>
        </div>
        {httpsLine && <p className="small muted" style={{ marginTop: 14 }}>{httpsLine}</p>}
        {vmLine && <p className="small muted">{vmLine}</p>}
        <table className="table" style={{ marginTop: 17 }}>
          <tbody>
            <tr><th>Certificate signature</th><td>{v.rows.certSig}</td></tr>
            <tr><th>Certificate issuer</th><td>{v.rows.certIssuer}</td></tr>
            <tr><th>Certificate validity</th><td>{v.rows.certValidity}</td></tr>
            <tr><th>Certificate trust chain</th><td>{v.rows.certTrust}</td></tr>
            <tr><th>P-256 CA in chain</th><td>{v.rows.certP256}</td></tr>
            <tr><th>TLS version</th><td>{v.rows.tlsVersion}</td></tr>
            <tr><th>Negotiated group</th><td>{v.rows.negoGroup}</td></tr>
            <tr><th>Cipher suite</th><td>{v.rows.cipherSuite}</td></tr>
            <tr><th>Key exchange classification</th><td>{v.rows.kxClass}</td></tr>
            <tr><th>Overall assessment</th><td>{v.rows.overall}</td></tr>
          </tbody>
        </table>
        <p className="helper">A browser page cannot inspect the remote negotiated TLS group or full certificate chain through ordinary JavaScript. The backend must make and report a real TLS connection — here that is the VM engineering server's <code>/verify</code> endpoint; the certificate record comes from the public Certificate Transparency logs at crt.sh.</p>
        <p className="small">
          Full independent checks:{' '}
          <a href={`https://www.ssllabs.com/ssltest/analyze.html?d=${encodeURIComponent(domain)}`} target="_blank" rel="noopener noreferrer">
            run {domain} through SSL Labs
          </a>{' '}
          ·{' '}
          <a href={`https://crt.sh/?q=${encodeURIComponent(domain)}`} target="_blank" rel="noopener noreferrer">
            view its Certificate Transparency record on crt.sh
          </a>
        </p>
        <h3 className="sub">Verify the post-quantum handshake yourself</h3>
        <pre className="code">{sclientCmd}</pre>
        <div className="btnrow"><CopyButton text={sclientCmd} label="Copy command" /></div>
      </section>

      <section className="panel">
        <div className="section-head">
          <div><h2>Deployment compatibility</h2><p>Compatibility depends on the exact service, TLS library, build, and certificate workflow. Click a provider for its full install instructions for {domain}.</p></div>
          <span className="step">05 / DEPLOY</span>
        </div>

        <ProviderAccordion title="Cloudflare" badge="Verify per feature">
          <p>Cloudflare has documented specific ML-DSA origin-authentication use cases and hybrid ML-KEM key exchange. These do not mean arbitrary ML-DSA certificates can be used as public-facing edge certificates. Check the supported parameter set and exact feature before deployment. Cloudflare's own documented example uses <strong>ML-DSA-44</strong>; this toolkit generates ML-DSA-65 — check the parameter set your setup accepts before uploading.</p>
          <ol>
            <li><strong>Make the signed certificate first.</strong> Generate the ML-DSA-65 key in the Key and certificate workflow section, then run the install-pack commands. You end up with <code>{domain}.crt</code> and <code>{domain}.mldsa65.key</code>.</li>
            <li><strong>Add the site to Cloudflare</strong> and make sure the DNS records for {domain} are proxied (orange cloud) so traffic passes through Cloudflare's edge.</li>
            <li><strong>Open SSL/TLS → Origin Server</strong> in the Cloudflare dashboard, go to <strong>Authenticated Origin Pulls</strong>, and upload the ML-DSA certificate and its private key.</li>
            <li><strong>Add the issuing CA</strong> (the private CA that signed your certificate) under <strong>Custom Origin Trust Store</strong>, so Cloudflare's edge trusts the ML-DSA certificate on your origin.</li>
            <li><strong>Set the SSL/TLS encryption mode to Full (Strict)</strong> under SSL/TLS → Overview.</li>
            <li><strong>Key exchange:</strong> Cloudflare's edge negotiates the ML-KEM-768-based hybrid group (X25519MLKEM768) with visitors automatically — there is nothing extra to configure for that part.</li>
            <li><strong>Check it worked:</strong> re-run “Check domain” above and confirm the handshake result in the Live TLS verification section, or verify with the <code>openssl s_client</code> command shown there.</li>
          </ol>
        </ProviderAccordion>

        <ProviderAccordion title="Self-hosted Nginx" badge="Build-dependent">
          <p>Support depends on the Nginx build and the TLS library it is linked against, plus the available algorithms and configuration directives. An OpenSSL installation on the host does not by itself prove that Nginx uses it.</p>
          <p className="code">openssl version -a<br />nginx -V</p>
          <ol>
            <li><strong>Make the signed certificate</strong> with the install-pack commands, using the ML-DSA-65 key you generated.</li>
            <li>
              <strong>Install the files</strong> on the server, with the key readable only by root:
              <pre className="code" style={{ marginTop: 10 }}>{installCmd}</pre>
            </li>
            <li>
              <strong>Configure the server block</strong> — install the certificate and key, restrict to TLS 1.3, and enable the ML-KEM key exchange:
              <pre className="code" style={{ marginTop: 10 }}>{nginxCmd}</pre>
              <div className="btnrow"><CopyButton text={nginxCmd} label="Copy config" /></div>
            </li>
            <li><strong>Test and reload:</strong> <code>sudo nginx -t &amp;&amp; sudo systemctl reload nginx</code></li>
            <li><strong>Verify the handshake</strong> with the <code>openssl s_client</code> command in the Live TLS verification section — it should negotiate X25519MLKEM768 / MLKEM768 with the ML-DSA-65 certificate.</li>
          </ol>
        </ProviderAccordion>

        <ProviderAccordion title="Apache HTTP Server" badge="Build-dependent">
          <p>Verify the exact Apache build, linked TLS library, provider configuration, certificate parsing, and negotiated handshake. Do not assume support from the installed OpenSSL version alone. Works when Apache's mod_ssl is built against OpenSSL 3.5 or later — check with <code>openssl version</code> (must show 3.5+) and <code>apachectl -V</code>.</p>
          <ol>
            <li><strong>Make the signed certificate</strong> with the install-pack commands, using the ML-DSA-65 key you generated.</li>
            <li>
              <strong>Install the files</strong> on the server, with the key readable only by root:
              <pre className="code" style={{ marginTop: 10 }}>{installCmd}</pre>
            </li>
            <li><strong>Enable SSL</strong> if it is not already on: <code>sudo a2enmod ssl</code> (Debian/Ubuntu) or make sure <code>mod_ssl</code> is loaded on other distributions.</li>
            <li>
              <strong>Configure the virtual host</strong> — install the certificate and key, restrict to TLS 1.3, and set the ML-KEM groups through OpenSSL:
              <pre className="code" style={{ marginTop: 10 }}>{apacheCmd}</pre>
              <div className="btnrow"><CopyButton text={apacheCmd} label="Copy config" /></div>
            </li>
            <li><strong>Test and reload:</strong> <code>sudo apachectl configtest &amp;&amp; sudo systemctl reload apache2</code> (use <code>httpd</code> instead of <code>apache2</code> on RHEL-family systems).</li>
            <li><strong>Verify the handshake</strong> with the <code>openssl s_client</code> command in the Live TLS verification section.</li>
          </ol>
        </ProviderAccordion>

        <ProviderAccordion title="AWS · Azure · Google Cloud" badge="Service-specific">
          <p>Cloud support varies by product and termination point. A VM you manage, a managed load balancer, and a CDN can have different cryptographic capabilities. Each service needs a documented capability check and a live test. These managed services are <strong>not listed as supported</strong> for this ML-DSA certificate until that service-specific verification is done — do not assume ML-DSA certificate import or PQC negotiation works on them. On a VM you manage yourself on any of these clouds, the self-hosted Nginx or Apache instructions above apply, because you control the OpenSSL 3.5+ build.</p>
        </ProviderAccordion>
      </section>

      <section className="panel">
        <div className="section-head">
          <div><h2>Migration checklist</h2><p>Use evidence from your own infrastructure before declaring a domain post-quantum ready. The Inspect and Re-test rows fill in live from your domain checks.</p></div>
          <span className="step">06 / PLAN</span>
        </div>
        <table className="table">
          <tbody>
            <tr><th>1. Inventory</th><td>List every hostname, subdomain, API endpoint, load balancer, CDN, and origin. Currently checking: <strong>{domain}</strong> — change it in the Check a domain section and every section on this page follows.</td></tr>
            <tr><th>2. Inspect</th><td>Record certificate algorithms, trust chains, TLS versions, negotiated groups, and cipher suites. <span>{v.checklistInspect}</span></td></tr>
            <tr><th>3. Validate</th><td>Confirm algorithm support in the exact server build and provider service. <span>Use the Deployment compatibility section: only Cloudflare (per feature) and self-hosted OpenSSL 3.5+ builds have documented routes for this certificate.</span></td></tr>
            <tr><th>4. Deploy</th><td>Use a documented CA and key-management workflow. Protect private keys and plan rotation. <span>{checklistDeploy}</span></td></tr>
            <tr><th>5. Re-test</th><td>Probe each endpoint from outside the infrastructure and report certificate and key exchange results separately. <span>{v.checklistRetest}</span></td></tr>
          </tbody>
        </table>
      </section>

      <footer className="footer">
        <span>Quantum SSL · Post-Quantum TLS Toolkit</span>
        <span>{footerStatus}</span>
      </footer>
    </div>
  );
}
