export const DAILY_LIMIT = 30;
export const GEN_STORE_KEY = 'qssl_daily_generations';
export const VM_BASE = (import.meta.env?.VITE_VM_BASE || 'https://api.replanzo.com').replace(/\/$/, '');

export function vmFetch(path, ms) {
  return fetchWithTimeout(`/vm-api${path}`, {}, ms);
}
export const OID_MLDSA65 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]; /* 2.16.840.1.101.3.4.3.18 */
export const OID_MLKEM768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]; /* 2.16.840.1.101.3.4.4.2 */

export function cleanDomain(raw) {
  const d = (raw || 'example.com')
    .trim()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
  return d || 'example.com';
}

function bufToB64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function pem(label, buf) {
  const b = bufToB64(buf).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b}\n-----END ${label}-----`;
}

export function downloadFile(name, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

export function hex(bytes, sep) {
  return Array.from(bytes)
    .map((x) => x.toString(16).padStart(2, '0'))
    .join(sep);
}

export function fetchWithTimeout(url, opts, ms) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  return fetch(url, { ...(opts || {}), signal: ctrl.signal }).finally(() => clearTimeout(t));
}

/* Minimal DER helpers — wrap ML-DSA / ML-KEM seeds as PKCS#8 private keys (seed-only form, OpenSSL 3.5). */
function derLen(n) {
  if (n < 128) return [n];
  const b = [];
  let v = n;
  while (v > 0) {
    b.unshift(v & 255);
    v = v >> 8;
  }
  return [128 | b.length].concat(b);
}
function der(tag, content) {
  const c = Array.from(content);
  return [tag].concat(derLen(c.length), c);
}
function derSeq(parts) {
  let c = [];
  parts.forEach((p) => { c = c.concat(p); });
  return der(0x30, c);
}
function derOid(contentBytes) { return der(0x06, contentBytes); }
function derOctet(bytes) { return der(0x04, Array.from(bytes)); }

export function pkcs8Seed(oidBytes, seed) {
  const algId = derSeq([derOid(oidBytes)]);
  const priv = derOctet(derOctet(seed));
  const ver = der(0x02, [0]);
  return new Uint8Array(derSeq([ver, algId, priv]));
}

export function localDateKey(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

export function loadGenState() {
  const today = localDateKey(new Date());
  try {
    const raw = localStorage.getItem(GEN_STORE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.date === today && typeof parsed.count === 'number') {
        return { date: today, count: parsed.count };
      }
    }
  } catch (e) {}
  return { date: today, count: 0 };
}

export function saveGenState(state) {
  try { localStorage.setItem(GEN_STORE_KEY, JSON.stringify(state)); } catch (e) {}
}

export function formatCountdown() {
  const now = new Date();
  const mid = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 0, 0, 0, 0);
  const totalSec = Math.max(0, Math.ceil((mid.getTime() - now.getTime()) / 1000));
  const pad2 = (n) => String(n).padStart(2, '0');
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return `${pad2(h)}:${pad2(m)}:${pad2(s)}`;
}

export function buildInstallPack(domain) {
  return [
    `Full PQC install pack for ${domain}`,
    'Classification: Full PQC — ML-DSA-65 certificate signature (FIPS 204), ML-KEM-768 TLS key exchange (FIPS 203). No classical algorithms.',
    '',
    'Files you downloaded from the page:',
    `  ${domain}.mldsa65.key   — ML-DSA-65 private key (seed-only PKCS#8). Keep secret.`,
    `  ${domain}.mlkem768.key  — ML-KEM-768 private key (seed form). Keep secret.`,
    '',
    '1) Verify / expand the ML-DSA-65 key (OpenSSL 3.5+):',
    `  openssl pkey -in ${domain}.mldsa65.key -text -noout`,
    '',
    '2) Create the signed ML-DSA-65 certificate:',
    `  openssl req -new -x509 -key ${domain}.mldsa65.key -out ${domain}.crt -days 5475 \\`,
    `    -subj "/CN=${domain}" \\`,
    `    -addext "subjectAltName=DNS:${domain}" \\`,
    '    -addext "basicConstraints=CA:FALSE" \\',
    '    -addext "keyUsage=digitalSignature"',
    '',
    '3) Cloudflare install (supported route):',
    `  SSL/TLS -> Origin Server / Authenticated Origin Pulls: upload ${domain}.crt and the key,`,
    '  add the issuing CA under Custom Origin Trust Store, set SSL mode to Full (Strict).',
    '',
    '4) Or Nginx (OpenSSL 3.5+):',
    `  ssl_certificate     /etc/ssl/${domain}.crt;`,
    `  ssl_certificate_key /etc/ssl/${domain}.mldsa65.key;`,
    '  ssl_protocols TLSv1.3;',
    '  ssl_ecdh_curve MLKEM768:X25519MLKEM768;',
    '  then: sudo nginx -t && sudo systemctl reload nginx',
    '',
    '5) Verify the live handshake:',
    `  openssl s_client -connect ${domain}:443 -groups X25519MLKEM768`,
    '',
    'Trust note: this is a private-CA certificate for Cloudflare Origin Pull / your own OpenSSL 3.5+ servers.',
    'No public CA issues ML-DSA certificates yet, so browsers will not trust it on the open web.',
  ].join('\n');
}

function normKey(k) { return String(k).toLowerCase().replace(/[^a-z0-9]/g, ''); }
function findVal(obj, names) {
  if (!obj || typeof obj !== 'object') return undefined;
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length; i++) {
    for (let j = 0; j < names.length; j++) {
      if (normKey(keys[i]) === names[j]) {
        const v = obj[keys[i]];
        if (v !== null && v !== undefined && typeof v !== 'object') return v;
      }
    }
  }
  for (let i = 0; i < keys.length; i++) {
    const sub = findVal(obj[keys[i]], names);
    if (sub !== undefined) return sub;
  }
  return undefined;
}
function findSection(obj, names) {
  if (!obj || typeof obj !== 'object') return null;
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length; i++) {
    if (names.indexOf(normKey(keys[i])) >= 0 && obj[keys[i]] && typeof obj[keys[i]] === 'object') {
      return obj[keys[i]];
    }
  }
  return null;
}
function fmtVal(v) {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v === 'boolean') return v ? 'Yes' : 'No';
  return String(v);
}
function fmtDate(s) {
  return s ? String(s).replace(/(\d{4}-\d{2}-\d{2})T/, '$1 ').replace(/\.\d+Z?$/, '') : null;
}
function classifyAlg(s) {
  if (!s) return null;
  const str = String(s);
  if (/slh[\s-]?dsa/i.test(str)) return 'SLH-DSA (Full PQC)';
  if (/ml[\s-]?dsa|ml[\s-]?kem/i.test(str)) return 'Full PQC';
  if (/rsa|ecdsa|ecc|ed25519|x25519|classical/i.test(str)) return 'Classical';
  return null;
}
function classifyGroup(g) {
  if (!g) return null;
  const str = String(g);
  if (/x25519mlkem768|secp256r1mlkem768|secp384r1mlkem|kyber|hybrid/i.test(str)) return 'Hybrid';
  if (/ml[\s-]?kem/i.test(str)) return 'Full PQC';
  if (/x25519|secp|prime256|ffdhe|ecdh|rsa/i.test(str)) return 'Classical';
  return null;
}
function normClass(v) {
  const s = fmtVal(v);
  if (!s) return null;
  if (/full|pure/i.test(s)) return 'Full PQC';
  if (/hybrid/i.test(s)) return 'Hybrid';
  if (/classical/i.test(s)) return 'Classical';
  return s;
}

export function deriveVerification(scan) {
  if (!scan.hasRun) {
    return {
      certSourcePill: { text: 'Source: crt.sh — not run yet', cls: '' },
      hsSourcePill: { text: 'Source: VM /verify — not run yet', cls: '' },
      rows: {
        certSig: 'Not checked',
        certPubKey: 'Not checked',
        certIssuer: 'Not checked',
        certValidity: 'Not checked',
        certTrust: 'Not checked',
        certP256: 'Not checked',
        tlsVersion: 'Not checked',
        negoGroup: 'Not checked',
        hybridProbe: 'Not checked',
        cipherSuite: 'Not checked',
        kxClass: 'Not checked',
        overall: 'Not checked',
      },
      tiles: {
        dsa: { text: 'Not checked yet — run Check a domain', cls: 'grey' },
        kem: { text: 'Not checked yet — run Check a domain', cls: 'grey' },
        slh: { text: 'Not checked yet — run Check a domain', cls: 'grey' },
      },
      checklistInspect: 'No live check run yet — run “Check domain” above and this row records what the sources actually reported.',
      checklistRetest: 'Not re-tested yet.',
    };
  }

  const { vm, ct, ctErr, vmErr, checkedDomain, checkedAt } = scan;
  const vmUnreachable = Boolean(vm && vm.reachable === false);
  const vmUnreachReason = vmUnreachable ? (fmtVal(vm.error || vm.reason) || 'host unreachable from VM') : null;
  const vmLive = vm && !vmUnreachable ? vm : null;

  const certSec = vmLive ? (findSection(vmLive, ['certificate', 'cert', 'tlscertificate', 'leaf']) || vmLive) : null;
  const hsSec = vmLive ? (findSection(vmLive, ['keyexchange', 'handshake', 'tls', 'connection', 'negotiation']) || vmLive) : null;

  const vmAlg = certSec ? fmtVal(findVal(certSec, ['publickeyalgorithm', 'keyalgorithm', 'certalgorithm', 'certificatealgorithm', 'algorithm'])) : null;
  const vmSig = certSec ? fmtVal(findVal(certSec, ['signaturealgorithm', 'signature', 'sigalg'])) : null;
  const vmIssuer = certSec ? fmtVal(findVal(certSec, ['issuer', 'issuername', 'issuercn'])) : null;
  const vmExpiry = certSec ? fmtDate(findVal(certSec, ['expires', 'expiry', 'notafter', 'validto', 'expiresat', 'validuntil'])) : null;
  const verifyCode = vmLive ? fmtVal(findVal(vmLive, ['verifyreturncode', 'verifyresult'])) : null;
  const chainArr = certSec && Array.isArray(certSec.chain) ? certSec.chain : null;
  const chainSummary = chainArr && chainArr.length
    ? chainArr.map((c) => `${c.role ? `${c.role}: ` : ''}${c.subject || c.issuer || 'unknown'}`).join(' → ')
    : null;

  let vmCertClass = normClass(certSec ? findVal(certSec, ['classification', 'pqcclassification', 'pqcstatus', 'class']) : undefined);
  if (!vmCertClass && vmLive) vmCertClass = normClass(findVal(vmLive, ['certificateclassification', 'certclassification']));
  let certClass = vmCertClass || classifyAlg(vmSig) || classifyAlg(vmAlg);
  if (!certClass && ct) certClass = 'Classical';

  let certSig = 'Checking…';
  if (vmSig || vmAlg) {
    certSig = `${vmSig || vmAlg} — from the VM verify endpoint (live)`;
  } else if (ct) {
    certSig = 'Not published by crt.sh (it logs the certificate, not its signature algorithm). No public CA issues ML-DSA certificates yet, so a publicly logged certificate is classical (RSA/ECC). The VM verify endpoint reports the exact algorithm when it answers.';
  } else if (vmUnreachable) {
    certSig = `Unreachable — ${vmUnreachReason} (VM /verify)`;
  } else if (ctErr) {
    certSig = `Did not answer — crt.sh: ${ctErr}. The VM verify endpoint did not supply a signature algorithm either.`;
  }

  let certPubKey = 'Checking…';
  if (vmAlg) {
    certPubKey = `${vmAlg} — from the VM verify endpoint (live)`;
  } else if (vmUnreachable) {
    certPubKey = `Unreachable — ${vmUnreachReason} (VM /verify)`;
  } else if (ct) {
    certPubKey = 'Not published by crt.sh — the VM verify endpoint reports this when it answers.';
  } else if (ctErr || vmErr) {
    certPubKey = 'Did not answer — neither crt.sh nor the VM verify endpoint reported the public key algorithm.';
  }

  let certIssuer = 'Checking…';
  if (ct && ct.issuer_name) certIssuer = `${ct.issuer_name} — from crt.sh (live)`;
  else if (vmIssuer) certIssuer = `${vmIssuer} — from the VM verify endpoint (live)`;
  else if (vmUnreachable) certIssuer = `Unreachable — ${vmUnreachReason} (VM /verify)`;
  else if (ctErr) certIssuer = `Did not answer — crt.sh: ${ctErr}`;

  let certValidity = 'Checking…';
  let certTrust = 'Checking…';
  if (ct) {
    const days = Math.round((new Date(ct.not_after) - Date.now()) / 86400000);
    const daysTxt = isNaN(days) ? '' : ` (${days >= 0 ? `${days} days left` : `expired ${Math.abs(days)} days ago`})`;
    certValidity = `Valid from ${fmtDate(ct.not_before) || '—'} to ${fmtDate(ct.not_after) || '—'}${daysTxt} — from crt.sh (live)`;
    certTrust = `Publicly trusted — issued by ${ct.issuer_name || 'a public CA'} and logged in Certificate Transparency (crt.sh, live). Classical trust chain: no public CA issues ML-DSA certificates yet.${verifyCode || chainSummary ? ` VM chain check: ${verifyCode || 'checked'}${chainSummary ? ` (${chainSummary})` : ''}.` : ''}`;
  } else if (vmLive && (vmExpiry || verifyCode || chainSummary)) {
    certValidity = vmExpiry ? `Expires ${vmExpiry} — from the VM verify endpoint (live)` : 'Not reported by the VM verify endpoint';
    certTrust = `Verified by VM (${verifyCode || 'checked'})${chainSummary ? ` — ${chainSummary}` : ''}. crt.sh ${ctErr ? `did not answer (${ctErr})` : 'checking…'}.`;
  } else if (vmUnreachable) {
    certValidity = `Unreachable — ${vmUnreachReason} (VM /verify)`;
    certTrust = `Unreachable — ${vmUnreachReason} (VM /verify)`;
  } else if (ctErr) {
    certValidity = `Did not answer — crt.sh: ${ctErr}`;
    certTrust = `Did not answer — crt.sh: ${ctErr}`;
  }

  let p256 = null;
  if (vmLive) {
    const p256v = findVal(certSec, ['p256cainchain', 'p256inchain', 'hasp256ca', 'p256ca', 'p256chain', 'p256'])
      ?? findVal(vmLive, ['p256cainchain', 'p256inchain', 'hasp256ca', 'p256ca', 'p256chain', 'p256']);
    const p256Note = fmtVal(findVal(vmLive, ['chromep256note', 'p256note']));
    if (p256v !== undefined) p256 = `${fmtVal(p256v)}${p256Note ? ` — ${p256Note}` : ''} — from the VM verify endpoint (live)`;
    else if (/p-?256|prime256v1/i.test(JSON.stringify(vmLive))) p256 = 'Yes — P-256 appears in the chain data returned by the VM verify endpoint';
    else p256 = 'No P-256 found in the data returned by the VM verify endpoint';
  } else if (vmUnreachable) {
    p256 = `Unreachable — ${vmUnreachReason} (VM /verify)`;
  }
  const certP256 = p256 || (ct || ctErr || vmErr
    ? 'Not checked live — crt.sh does not publish the CA chain curves. The VM verify endpoint reports this when it answers; otherwise use the SSL Labs link below.'
    : 'Checking…');

  const certSourcePill = {
    text: ct ? 'Source: crt.sh — answered live' : (ctErr ? 'Source: crt.sh — did not answer' : 'Source: crt.sh — checking…'),
    cls: ct ? 'ok' : (ctErr ? 'bad' : ''),
  };

  const vmTls = vmLive ? fmtVal(findVal(hsSec, ['tlsversion', 'protocol', 'version', 'tls']) ?? findVal(vmLive, ['tlsversion', 'protocol', 'tls'])) : null;
  const vmGroup = hsSec ? fmtVal(findVal(hsSec, ['negotiatedgroup', 'group', 'namedgroup', 'keyexchange', 'groups', 'curves'])) : null;
  const vmCipher = vmLive ? fmtVal(findVal(hsSec, ['cipher', 'ciphersuite', 'ciphersuitename']) ?? findVal(vmLive, ['cipher', 'ciphersuite', 'ciphersuitename'])) : null;
  const hybridSup = hsSec ? findVal(hsSec, ['hybridmlkemsupported', 'hybridsupported']) : undefined;
  const hybridGrp = hsSec ? fmtVal(findVal(hsSec, ['hybridprobegroup', 'probegroup'])) : null;
  const hsClass = normClass(hsSec && hsSec !== vmLive ? findVal(hsSec, ['classification', 'pqcclassification', 'pqcstatus', 'class']) : undefined) || classifyGroup(vmGroup);

  let tlsVersion = 'Checking…';
  let negoGroup = 'Checking…';
  let hybridProbe = 'Checking…';
  let cipherSuite = 'Checking…';
  let kxClass = 'Checking…';
  let hsSourcePill = { text: 'Source: VM /verify — checking…', cls: '' };

  if (vmLive) {
    tlsVersion = vmTls ? `${vmTls} — from the VM verify endpoint (live)` : 'Not reported by the VM verify endpoint';
    negoGroup = vmGroup ? `${vmGroup} — from the VM verify endpoint (live)` : 'Not reported by the VM verify endpoint';
    if (hybridSup !== undefined) {
      hybridProbe = `${fmtVal(hybridSup)}${hybridGrp ? ` (${hybridGrp})` : ''} — from the VM verify endpoint (live)`;
    } else if (vmGroup && classifyGroup(vmGroup) === 'Hybrid') {
      hybridProbe = `Yes (${vmGroup}) — from the VM verify endpoint (live)`;
    } else {
      hybridProbe = 'Not reported by the VM verify endpoint';
    }
    cipherSuite = vmCipher ? `${vmCipher} — from the VM verify endpoint (live)` : 'Not reported by the VM verify endpoint';
    kxClass = hsClass ? `${hsClass} — from the VM verify endpoint (live)` : 'Not determined by the VM verify endpoint';
    hsSourcePill = { text: 'Source: VM /verify — answered live', cls: 'ok' };
  } else if (vmUnreachable) {
    tlsVersion = `Unreachable — ${vmUnreachReason} (VM /verify)`;
    negoGroup = `Unreachable — ${vmUnreachReason} (VM /verify)`;
    hybridProbe = `Unreachable — ${vmUnreachReason} (VM /verify)`;
    cipherSuite = `Unreachable — ${vmUnreachReason} (VM /verify)`;
    kxClass = `Unreachable — ${vmUnreachReason} (VM /verify)`;
    hsSourcePill = { text: 'Source: VM /verify — host unreachable', cls: 'bad' };
  } else if (vmErr) {
    tlsVersion = `Did not answer — the VM /verify endpoint did not respond from this browser (${vmErr}). A browser cannot read this itself.`;
    negoGroup = 'Did not answer — the VM /verify endpoint did not respond from this browser. A browser cannot read this itself.';
    hybridProbe = 'Did not answer — the VM /verify endpoint did not respond from this browser.';
    cipherSuite = 'Did not answer — the VM /verify endpoint did not respond from this browser. A browser cannot read this itself.';
    kxClass = 'Not checked live — use the SSL Labs link or the openssl s_client command below.';
    hsSourcePill = { text: 'Source: VM /verify — did not answer', cls: 'bad' };
  }

  let overall = 'Checking…';
  if (certClass && vmLive && hsClass) {
    const ov = (certClass === 'Full PQC' && hsClass === 'Full PQC')
      ? 'Full PQC'
      : ((certClass === 'Classical' && hsClass === 'Classical') ? 'Classical' : 'Hybrid');
    overall = `${ov} — certificate: ${certClass}, handshake: ${hsClass}. Full PQC needs both to be post-quantum.`;
  } else if (certClass) {
    overall = `Certificate is ${certClass}; the handshake was not checked live, so the overall classification is not claimed. Run the VM verify endpoint, the SSL Labs link or the openssl command below for the handshake half.`;
  } else if (vmUnreachable) {
    overall = `Unreachable — VM /verify could not connect to ${checkedDomain} (${vmUnreachReason}).`;
  } else if (ctErr && vmErr) {
    overall = `Not determined — neither live source answered (crt.sh: ${ctErr}; VM /verify: ${vmErr}). Nothing has been filled in by guesswork.`;
  }

  let dsaTile = { text: `Checking ${checkedDomain}…`, cls: 'grey' };
  if (vmSig && /ml[\s-]?dsa/i.test(vmSig)) {
    dsaTile = { text: `Live: ${checkedDomain}’s certificate uses ML-DSA (VM /verify)`, cls: '' };
  } else if (vmSig && /slh[\s-]?dsa/i.test(vmSig)) {
    dsaTile = { text: `Live: ${checkedDomain}’s certificate uses SLH-DSA, not ML-DSA-65 (VM /verify)`, cls: 'amber' };
  } else if (certClass) {
    dsaTile = { text: `Live: ${checkedDomain}’s certificate does not use ML-DSA-65 — it is ${certClass.toLowerCase()}`, cls: 'amber' };
  } else if (vmUnreachable) {
    dsaTile = { text: `Unreachable — VM /verify could not connect to ${checkedDomain}`, cls: 'red' };
  } else if (ctErr && vmErr) {
    dsaTile = { text: 'Did not answer — neither crt.sh nor the VM /verify endpoint responded', cls: 'red' };
  }

  let kemTile = { text: `Checking ${checkedDomain}…`, cls: 'grey' };
  if (vmGroup && /mlkem|kyber/i.test(vmGroup.replace(/[\s-]/g, ''))) {
    kemTile = {
      text: `Live: ${checkedDomain} negotiates ${vmGroup} — ML-KEM-768 is in the key exchange (${hsClass || 'checked'}, VM /verify)`,
      cls: hsClass === 'Full PQC' ? '' : 'amber',
    };
  } else if (vmGroup) {
    kemTile = { text: `Live: ${checkedDomain} negotiates ${vmGroup} — no ML-KEM (VM /verify)`, cls: 'amber' };
  } else if (vmUnreachable) {
    kemTile = { text: `Unreachable — VM /verify could not connect to ${checkedDomain}`, cls: 'red' };
  } else if (vmErr) {
    kemTile = { text: 'Did not answer — the VM /verify endpoint did not respond, and a browser cannot read the negotiated group', cls: 'red' };
  }

  let slhTile = { text: `Checking ${checkedDomain}…`, cls: 'grey' };
  if (vmSig && /slh[\s-]?dsa/i.test(vmSig)) {
    slhTile = { text: `Live: ${checkedDomain}’s certificate uses SLH-DSA (VM /verify)`, cls: '' };
  } else if (certClass || vmSig) {
    slhTile = { text: `Live: ${checkedDomain}’s certificate does not use SLH-DSA`, cls: 'amber' };
  } else if (vmUnreachable) {
    slhTile = { text: `Unreachable — VM /verify could not connect to ${checkedDomain}`, cls: 'red' };
  } else if (ctErr && vmErr) {
    slhTile = { text: 'Did not answer — neither live source responded', cls: 'red' };
  }

  let checklistInspect = 'No live check run yet — run “Check domain” above and this row records what the sources actually reported.';
  let checklistRetest = 'Not re-tested yet.';
  if (ct || vmLive) {
    checklistInspect = `Last live check of ${checkedDomain} at ${checkedAt}: certificate ${certClass ? certClass.toLowerCase() : 'not determined'}${ct ? ' (crt.sh)' : ''}, handshake ${vmLive ? `${hsClass ? hsClass.toLowerCase() : 'answered, classification not reported'} (VM /verify)` : 'not checked live — VM /verify did not answer'}. Full detail in the Live TLS verification section.`;
    checklistRetest = `Re-tested at ${checkedAt} — certificate and handshake reported separately in the Live TLS verification section.`;
  }

  return {
    certSourcePill,
    hsSourcePill,
    rows: { certSig, certPubKey, certIssuer, certValidity, certTrust, certP256, tlsVersion, negoGroup, hybridProbe, cipherSuite, kxClass, overall },
    tiles: { dsa: dsaTile, kem: kemTile, slh: slhTile },
    checklistInspect,
    checklistRetest,
  };
}
