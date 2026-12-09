import { useState, useEffect, useRef } from 'react';
import {
  DAILY_LIMIT,
  cleanDomain,
  downloadFile,
  fetchWithTimeout,
  vmFetch,
  formatSeconds,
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

  const [footerStatus, setFooterStatus] = useState('Live checks and OpenSSL 3.5 certificate generation via the VM engineering server');
  const [vmOpenSsl, setVmOpenSsl] = useState('');

  const [rateLimit, setRateLimit] = useState({ limit: DAILY_LIMIT, remaining: DAILY_LIMIT, resetSec: 0 });
  const [isGenerating, setIsGenerating] = useState(false);
  const [genStatus, setGenStatus] = useState({ text: 'Nothing generated yet.', cls: '' });
  const [generated, setGenerated] = useState(null);
  const [checklistDeploy, setChecklistDeploy] = useState('No certificate generated yet in this session — generate a PQC certificate in the Key and certificate workflow section and this row updates.');

  const [scanStatus, setScanStatus] = useState({ text: 'Waiting for a domain check.', cls: '' });
  const [scanProgress, setScanProgress] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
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

  const remaining = Math.max(0, rateLimit.remaining);
  const limitReached = remaining === 0;

  useEffect(() => {
    let active = true;
    vmFetch('/health', 5000)
      .then((r) => {
        if (!r.ok) throw new Error(`health endpoint returned ${r.status}`);
        return r.json();
      })
      .then((data) => {
        if (!active) return;
        if (data?.openssl) setVmOpenSsl(data.openssl);
        setFooterStatus(`Live checks via crt.sh and OpenSSL 3.5 VM server (${data?.openssl || 'connected'})`);
      })
      .catch(() => {
        if (!active) return;
        setFooterStatus('Live checks via crt.sh · VM OpenSSL 3.5 server did not answer');
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!limitReached || rateLimit.resetSec <= 0) return;
    const id = setInterval(() => {
      setRateLimit((prev) => {
        if (prev.resetSec <= 1) return { ...prev, remaining: prev.limit, resetSec: 0 };
        return { ...prev, resetSec: prev.resetSec - 1 };
      });
    }, 1000);
    return () => clearInterval(id);
  }, [limitReached, rateLimit.resetSec]);

  async function handleGenerate() {
    const d = cleanDomain(domainInput);
    const valid = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(d);
    if (!valid) {
      setGenStatus({ text: 'Enter a valid hostname first, for example example.com.', cls: 'bad' });
      return;
    }

    setIsGenerating(true);
    setGenStatus({ text: `Generating genuine PQC certificate and keys for ${d} with OpenSSL 3.5 on the server…`, cls: '' });
    try {
      const r = await vmFetch('/generate', 30000, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: d }),
      });
      const data = await r.json().catch(() => ({}));

      if (data?.rate_limit) {
        setRateLimit({
          limit: data.rate_limit.limit_per_day ?? DAILY_LIMIT,
          remaining: data.rate_limit.remaining_today ?? 0,
          resetSec: data.rate_limit.seconds_until_reset ?? 0,
        });
      }

      if (r.status === 429) {
        setRateLimit((prev) => ({ ...prev, remaining: 0 }));
        setGenStatus({ text: data.error || `Daily limit reached (${DAILY_LIMIT} per day). Please come again tomorrow.`, cls: 'bad' });
        setTimeout(() => limitBoxRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 0);
        return;
      }

      if (!r.ok || !data?.files) {
        throw new Error(data.error || `Server returned ${r.status}`);
      }

      const sigAlg = data.certificate_signing_algorithm || 'ML-DSA (FIPS 204)';
      const kemAlg = data.tls_kem_algorithm || 'ML-KEM-768 (FIPS 203)';
      setGenerated({
        domain: data.domain || d,
        sigAlg,
        kemAlg,
        warning: data.warning || 'Private test CA. NOT browser-trusted.',
        verification: data.verification || {},
        files: data.files,
        pack: buildInstallPack(data.domain || d, sigAlg),
      });

      setChecklistDeploy(`OpenSSL 3.5 certificate generated for ${data.domain || d} (${sigAlg}) at ${new Date().toLocaleTimeString()} — download the leaf cert, CA cert, and keys, then deploy via a provider below.`);
      setGenStatus({
        text: `Generated genuine ${sigAlg} certificate + ${kemAlg} keypair for ${data.domain || d} using OpenSSL 3.5. Download now — temp files were deleted on the server.`,
        cls: 'ok',
      });
      setTimeout(() => genOutputRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 0);
    } catch (e) {
      setGenStatus({ text: `OpenSSL server generation failed: ${e.message}`, cls: 'bad' });
    } finally {
      setIsGenerating(false);
    }
  }

  function runCheck() {
    const d = cleanDomain(domainInput);
    const valid = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(d);
    if (!valid) {
      setScanStatus({ text: 'Enter a valid hostname, for example example.com.', cls: 'bad' });
      return;
    }

    setIsScanning(true);
    setScanProgress(10);
    setScanStatus({ text: `Checking ${d} live — certificate from crt.sh, handshake from the VM /verify endpoint…`, cls: '' });
    setHttpsLine(`Contacting https://${d} …`);
    setVmLine('VM engineering server: checking /verify endpoint…');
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
    let doneCount = 0;
    const stepDone = () => {
      doneCount += 1;
      setScanProgress(Math.min(100, Math.round(10 + (doneCount / 3) * 90)));
    };
    const t0 = Date.now();

    const httpsCheck = fetchWithTimeout(`https://${d}`, { mode: 'no-cors', cache: 'no-store' }, 12000)
      .then(() => {
        const ms = Date.now() - t0;
        setHttpsLine(`HTTPS endpoint: https://${d} answered in about ${ms} ms, so a TLS connection completed from this browser. The browser does not reveal that handshake's version, group or cipher to a web page — those fields below come from the VM verify endpoint or stay labelled as not checked live.`);
      })
      .catch(() => {
        setHttpsLine(`HTTPS endpoint: this browser could not complete a request to https://${d}. The certificate record below is from the public transparency logs.`);
      })
      .finally(stepDone);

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
      })
      .finally(stepDone);

    const vmCheck = vmFetch(`/verify?domain=${encodeURIComponent(d)}`, 15000)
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
      })
      .finally(stepDone);

    Promise.all([httpsCheck, ctCheck, vmCheck]).then(() => {
      const parts = [
        live.ct ? 'certificate from crt.sh' : 'crt.sh did not answer',
        live.vm ? 'handshake from VM /verify' : 'VM /verify did not answer',
      ];
      setScanProgress(100);
      setIsScanning(false);
      setScanStatus({
        text: `Check finished for ${d}: ${parts.join(' · ')}. Full results in the Live TLS verification section.`,
        cls: live.ct || live.vm ? 'ok' : 'bad',
      });
      verifyPanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }

  const v = deriveVerification(scan);
  const sclientCmd = `openssl s_client -connect ${domain}:443 -groups X25519MLKEM768`;
  const installCmd = `sudo install -m 644 ${domain}.crt /etc/ssl/${domain}.crt\nsudo install -m 600 ${domain}.mldsa44.key /etc/ssl/${domain}.mldsa44.key`;
  const nginxCmd = `ssl_certificate     /etc/ssl/${domain}.crt;\nssl_certificate_key /etc/ssl/${domain}.mldsa44.key;\nssl_protocols TLSv1.3;\nssl_ecdh_curve MLKEM768:X25519MLKEM768;`;
  const apacheCmd = `<VirtualHost *:443>\n  ServerName ${domain}\n  SSLEngine on\n  SSLCertificateFile /etc/ssl/${domain}.crt\n  SSLCertificateKeyFile /etc/ssl/${domain}.mldsa44.key\n  SSLProtocol -all +TLSv1.3\n  SSLOpenSSLConfCmd Groups MLKEM768:X25519MLKEM768\n</VirtualHost>`;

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
          <button className="btn" type="button" disabled={isScanning} onClick={runCheck}>
            {isScanning ? 'Checking…' : 'Check domain'}
          </button>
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
        {scanProgress !== null && (
          <div className="progress-wrap">
            <div className="progress-meta">
              <span>{isScanning ? 'Running live checks…' : 'Scan complete'}</span>
              <span>{scanProgress}%</span>
            </div>
            <div
              className="progress-track"
              role="progressbar"
              aria-valuenow={scanProgress}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Domain scan progress"
            >
              <div
                className={`progress-fill${scanStatus.cls === 'bad' && !isScanning ? ' bad' : ''}`}
                style={{ width: `${scanProgress}%` }}
              />
            </div>
          </div>
        )}
      </section>

      <section className="panel">
        <div className="section-head">
          <div><h2>Cryptographic profile</h2><p>Standardised post-quantum algorithms and their distinct roles. The status under each algorithm updates live from your domain check.</p></div>
          <span className="step">02 / ALGORITHMS</span>
        </div>
        <div className="grid">
          <article className="tile">
            <div className="k">Certificate authentication</div>
            <h3>ML-DSA-44</h3>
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
          <div><h2>Key and certificate workflow</h2><p>What this generates, and nothing else: one <strong>ML-DSA-44</strong> leaf certificate + leaf private key, signed by a private test CA, plus one <strong>ML-KEM-768 keypair</strong> for the TLS handshake. There is <strong>no ML-KEM certificate</strong> — ML-KEM never signs a certificate, it only agrees the TLS session key. Download the files below and use them in Nginx with the command shown after generation.</p></div>
          <span className="step">03 / GENERATION</span>
        </div>
        <div className="two">
          <div className="subpanel">
            <h3>OpenSSL 3.5 key &amp; certificate generation</h3>
            <p>Calls <code>POST /generate</code> on the OpenSSL 3.5 server to create a real ML-DSA-44 CA, a signed ML-DSA-44 leaf certificate, CSR, private keys, and an ML-KEM-768 keypair (keys only, no ML-KEM certificate). Temp files are deleted immediately after response; private keys are never logged. Download the files, then convert your Nginx config with the command in the generated bundle.</p>
            <span className="tag">{vmOpenSsl ? `Ready — ${vmOpenSsl.split(' ').slice(0, 2).join(' ')}` : 'Ready — OpenSSL 3.5 server'}</span>
          </div>
          <div className="subpanel">
            <h3>Private test CA (not browser-trusted)</h3>
            <p>Signed by an ephemeral private PQC CA for testing, Cloudflare Authenticated Origin Pulls, and controlled OpenSSL 3.5+ servers. Public browsers will reject private CAs until public CAs issue ML-DSA certificates.</p>
            <span className="tag amber">Private test CA · Not browser-trusted</span>
          </div>
        </div>
        <div className="btnrow">
          <button className="btn" type="button" disabled={limitReached || isGenerating} onClick={handleGenerate}>
            {isGenerating ? `Generating with OpenSSL 3.5 for ${domain}…` : `Generate PQC certificate for ${domain}`}
          </button>
        </div>
        <div className="statusline">
          <span className={`dot${genStatus.cls ? ` ${genStatus.cls}` : ''}`}></span>
          <span>{genStatus.text}</span>
        </div>
        <p className="helper">{remaining} of {rateLimit.limit} generations remaining today (server UTC limit).</p>
        <p className="helper">For unlimited certificates contact <a href="mailto:Nareshbabunuli@replanzo.com">Nareshbabunuli@replanzo.com</a></p>

        {limitReached && (
          <div ref={limitBoxRef} className="limitbox" role="status">
            <p><strong>You've reached today's limit of {rateLimit.limit} generations.</strong></p>
            <p>Please come again tomorrow — resets in:</p>
            <div className="countdown">{formatSeconds(rateLimit.resetSec)}</div>
            <p className="countdown-label" style={{ marginTop: 6 }}>Hours &nbsp;·&nbsp; Minutes &nbsp;·&nbsp; Seconds</p>
            <p className="small" style={{ margin: '8px 0 0' }}>The limit resets at midnight UTC.</p>
            <p style={{ margin: '10px 0 0' }}>For unlimited certificates contact <a href="mailto:Nareshbabunuli@replanzo.com">Nareshbabunuli@replanzo.com</a></p>
          </div>
        )}

        {generated && (
          <div ref={genOutputRef}>
            <h3 className="sub">OpenSSL 3.5 PQC certificate bundle for {generated.domain}</h3>
            <p className="muted small">{generated.warning} Download immediately — temp files were deleted on the server and are not stored anywhere.</p>
            <table className="table">
              <tbody>
                <tr><th>Classification</th><td><strong>Full PQC</strong> — generated and signed live by OpenSSL 3.5 (no classical algorithms)</td></tr>
                <tr><th>Certificate signing algorithm</th><td>{generated.sigAlg}</td></tr>
                <tr><th>Leaf signature / public key</th><td>{generated.verification.leaf_signature_algorithm || '—'} / {generated.verification.leaf_public_key_algorithm || '—'}</td></tr>
                <tr><th>TLS key exchange</th><td>{generated.kemAlg}</td></tr>
                <tr><th>Domain</th><td>{generated.domain}</td></tr>
                <tr><th>OpenSSL chain verification</th><td><code>{generated.verification.openssl_verify || '—'}</code> (leaf: {generated.verification.leaf_bytes ?? '—'} B, CA: {generated.verification.ca_bytes ?? '—'} B)</td></tr>
                <tr><th>Crypto self-tests</th><td>ML-DSA sign/verify: <strong>{generated.verification.mldsa_sign_verify_ok ? 'PASS' : 'FAIL'}</strong> · ML-KEM round-trip: <strong>{generated.verification.kem_roundtrip_ok ? 'PASS' : 'FAIL'}</strong></td></tr>
                <tr><th>Browser trust</th><td>Private test CA — <strong>not</strong> browser-trusted</td></tr>
              </tbody>
            </table>
            <div className="two">
              <div>
                <label className="flabel">Signed leaf certificate (leaf.crt)</label>
                <textarea value={generated.files['leaf.crt'] || ''} readOnly />
                <div className="btnrow">
                  <CopyButton text={generated.files['leaf.crt'] || ''} />
                  <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.leaf.crt`, generated.files['leaf.crt'] || '')}>Download leaf.crt</button>
                </div>
              </div>
              <div>
                <label className="flabel">Private CA certificate (ca.crt)</label>
                <textarea value={generated.files['ca.crt'] || ''} readOnly />
                <div className="btnrow">
                  <CopyButton text={generated.files['ca.crt'] || ''} />
                  <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.ca.crt`, generated.files['ca.crt'] || '')}>Download ca.crt</button>
                </div>
              </div>
            </div>
            <div className="two">
              <div>
                <label className="flabel">Leaf private key (leaf.key) — keep secret</label>
                <textarea value={generated.files['leaf.key'] || ''} readOnly />
                <div className="btnrow">
                  <CopyButton text={generated.files['leaf.key'] || ''} />
                  <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.leaf.key`, generated.files['leaf.key'] || '')}>Download leaf.key</button>
                </div>
              </div>
              <div>
                <label className="flabel">ML-KEM-768 private key (kem-768.key) — a key for the handshake, NOT a certificate — keep secret</label>
                <textarea value={generated.files['kem-768.key'] || ''} readOnly />
                <div className="btnrow">
                  <CopyButton text={generated.files['kem-768.key'] || ''} />
                  <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.kem-768.key`, generated.files['kem-768.key'] || '')}>Download kem-768.key</button>
                </div>
              </div>
            </div>
            <div className="btnrow" style={{ marginTop: 16 }}>
              {generated.files['leaf.csr'] && (
                <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.leaf.csr`, generated.files['leaf.csr'])}>Download leaf.csr</button>
              )}
              {generated.files['ca.key'] && (
                <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.ca.key`, generated.files['ca.key'])}>Download ca.key</button>
              )}
              {generated.files['kem-768.pub'] && (
                <button type="button" className="btn secondary small" onClick={() => downloadFile(`${generated.domain}.kem-768.pub`, generated.files['kem-768.pub'])}>Download kem-768.pub</button>
              )}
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
            <tr><th>Certificate public key</th><td>{v.rows.certPubKey}</td></tr>
            <tr><th>Certificate issuer</th><td>{v.rows.certIssuer}</td></tr>
            <tr><th>Certificate validity</th><td>{v.rows.certValidity}</td></tr>
            <tr><th>Certificate trust chain</th><td>{v.rows.certTrust}</td></tr>
            <tr><th>P-256 CA in chain</th><td>{v.rows.certP256}</td></tr>
            <tr><th>TLS version</th><td>{v.rows.tlsVersion}</td></tr>
            <tr><th>Negotiated group</th><td>{v.rows.negoGroup}</td></tr>
            <tr><th>Hybrid ML-KEM probe</th><td>{v.rows.hybridProbe}</td></tr>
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
          <p>Cloudflare has documented specific ML-DSA origin-authentication use cases and hybrid ML-KEM key exchange. These do not mean arbitrary ML-DSA certificates can be used as public-facing edge certificates. Check the supported parameter set and exact feature before deployment. Cloudflare's own documented example uses <strong>ML-DSA-44</strong>, which matches the key this toolkit generates — still verify the exact feature and parameter set your setup accepts before uploading.</p>
          <ol>
            <li><strong>Make the signed certificate first.</strong> Generate the ML-DSA-44 key in the Key and certificate workflow section, then run the install-pack commands. You end up with <code>{domain}.crt</code> and <code>{domain}.mldsa44.key</code>.</li>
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
            <li><strong>Make the signed certificate</strong> with the install-pack commands, using the ML-DSA-44 key you generated.</li>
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
            <li><strong>Verify the handshake</strong> with the <code>openssl s_client</code> command in the Live TLS verification section — it should negotiate X25519MLKEM768 / MLKEM768 with the ML-DSA-44 certificate.</li>
          </ol>
        </ProviderAccordion>

        <ProviderAccordion title="Apache HTTP Server" badge="Build-dependent">
          <p>Verify the exact Apache build, linked TLS library, provider configuration, certificate parsing, and negotiated handshake. Do not assume support from the installed OpenSSL version alone. Works when Apache's mod_ssl is built against OpenSSL 3.5 or later — check with <code>openssl version</code> (must show 3.5+) and <code>apachectl -V</code>.</p>
          <ol>
            <li><strong>Make the signed certificate</strong> with the install-pack commands, using the ML-DSA-44 key you generated.</li>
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
