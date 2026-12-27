const APP_TOKEN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJidW5kbGVfaWQiOiJjb20udGFydW4uY29pbmJveCIsImlkIjoxNDc2LCJ1c2VyX2lkIjoxNTk0fQ.CD4HqO_eeL0lNhSxc1AT_eNEiQAMphsfCuxuUsS7tmQ';
const MAX = 5000; // ek postback me zyada se zyada coins

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const b64 = d => btoa(String.fromCharCode(...new Uint8Array(d))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const enc = o => b64(new TextEncoder().encode(JSON.stringify(o)));

async function accessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const data = enc({ alg: 'RS256', typ: 'JWT' }) + '.' + enc({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g, '')), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(data));
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: data + '.' + b64(sig) }) });
  const j = await r.json();
  if (!j.access_token) throw new Error('Google token fail');
  return j.access_token;
}

export default {
  async fetch(req, env) {
    if (req.method !== 'POST') return new Response('CoinBox server chal raha hai');
    let p;
    try {
      const text = await req.text();
      p = text.trim().startsWith('{') ? JSON.parse(text) : Object.fromEntries(new URLSearchParams(text));
    } catch { return new Response('bad body', { status: 400 }); }

    const good = await sha(`${p.trans_id}${p.user_id}${p.coin_amount}${p.coin_currency}${APP_TOKEN}${env.S2S_TOKEN}`);
    if (!env.S2S_TOKEN || String(p.sig).toLowerCase() !== good) return new Response('bad signature', { status: 403 });
    if (!/^[\w-]{1,128}$/.test(p.user_id)) return new Response('bad user', { status: 400 });

    // Sirf task/event ke coins. coin_amount poore offer ka total hota hai.
    const coins = p.type === 'event' ? Math.min(Math.floor(Number(p.event_coin_amount) || 0), MAX) : 0;

    const sa = JSON.parse(env.SERVICE_ACCOUNT);
    const root = `projects/${sa.project_id}/databases/(default)/documents`;
    const id = await sha(`${p.trans_id}|${p.type}|${p.event_name || ''}`);
    const writes = [{
      update: { name: `${root}/postbacks/${id}`, fields: { uid: { stringValue: p.user_id }, coins: { integerValue: String(coins) }, app: { stringValue: String(p.app_name || '') }, raw: { stringValue: JSON.stringify(p).slice(0, 1500) } } },
      currentDocument: { exists: false }
    }];
    if (coins > 0) writes.push({
      transform: { document: `${root}/users/${p.user_id}`, fieldTransforms: [{ fieldPath: 'coins', increment: { integerValue: String(coins) } }] },
      currentDocument: { exists: true }
    });
    const r = await fetch(`https://firestore.googleapis.com/v1/${root}:commit`, { method: 'POST', headers: { Authorization: 'Bearer ' + await accessToken(sa), 'Content-Type': 'application/json' }, body: JSON.stringify({ writes }) });
    if (r.ok) return new Response('ok');
    const err = await r.text();
    if (err.includes('ALREADY_EXISTS')) return new Response('duplicate');
    console.log(err);
    return new Response('database error', { status: 500 });
  }
};
