const express = require('express');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
app.use(cors());

// Raw body inahitajika kwa webhook signature (HMAC)
app.use('/api/webhook/payment', express.raw({ type: 'application/json' }));
app.use(express.json());

const PORT = process.env.PORT || 3000;
const FIREBASE_DB_URL = (process.env.FIREBASE_DB_URL || 'https://bongo-tamu-default-rtdb.firebaseio.com/bongotips').replace(/\/+$/, '');
const PAYMENT_API_KEY = process.env.PAYMENT_API_KEY || '';
const PAYMENT_PROVIDER_URL = process.env.PAYMENT_PROVIDER_URL || '';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || '';

const PACKAGE_DAYS = { daily: 1, weekly: 7, monthly: 30 };

function normalizePhone(phone) {
  return String(phone || '').replace(/\D/g, '');
}

async function fbRequest(path, method = 'GET', body = null) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(`${FIREBASE_DB_URL}${path}.json`, opts);
  if (!res.ok) throw new Error(`Firebase ${method} failed: ${res.status}`);
  return res.json();
}

function verifyWebhookSignature(rawBuffer, signatureHeader) {
  if (!WEBHOOK_SECRET) return true;
  if (!signatureHeader) return false;
  const expected = crypto.createHmac('sha256', WEBHOOK_SECRET).update(rawBuffer).digest('hex');
  const cleanSig = String(signatureHeader).replace(/^sha256=/i, '').trim();
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(cleanSig, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function activateVipForUser(phone, packageKey, reference) {
  const cleanPhone = normalizePhone(phone);
  const days = PACKAGE_DAYS[packageKey] || 1;
  const users = (await fbRequest('/users')) || {};

  let matchedKey = null;
  let matchedUser = null;
  for (const [key, user] of Object.entries(users)) {
    if (normalizePhone(user?.phone) === cleanPhone) {
      matchedKey = key;
      matchedUser = user;
      break;
    }
  }

  const now = Date.now();
  const baseTime = Number(matchedUser?.vipExpiresAt || 0) > now ? Number(matchedUser.vipExpiresAt) : now;
  const vipExpiresAt = baseTime + days * 24 * 60 * 60 * 1000;

  if (matchedKey) {
    await fbRequest(`/users/${matchedKey}`, 'PATCH', {
      packageKey,
      vipExpiresAt,
      lastPaymentRef: reference || `PAY-${now}`,
      updatedAt: now
    });
  } else {
    const newKey = `u_${cleanPhone || now}`;
    await fbRequest(`/users/${newKey}`, 'PUT', {
      phone: cleanPhone,
      packageKey,
      vipExpiresAt,
      lastPaymentRef: reference || `PAY-${now}`,
      createdAt: now
    });
  }
  return { phone: cleanPhone, packageKey, vipExpiresAt };
}

app.get('/', (req, res) => res.json({ ok: true, service: 'BONGOTIPS Payment API' }));

app.post('/api/payments/initiate', async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const packageKey = ['daily', 'weekly', 'monthly'].includes(req.body?.packageKey) ? req.body.packageKey : 'daily';
    if (!phone) return res.status(400).json({ ok: false, message: 'Weka namba ya simu sahihi.' });

    const packages = (await fbRequest('/packages')) || {};
    const amount = Number(packages?.[packageKey]?.price || 0);
    if (!amount || amount <= 0) return res.status(400).json({ ok: false, message: 'Bei ya kifurushi haijawekwa.' });

    const reference = `BT-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

    if (PAYMENT_PROVIDER_URL && PAYMENT_API_KEY) {
      const providerRes = await fetch(PAYMENT_PROVIDER_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${PAYMENT_API_KEY}`,
          'x-api-key': PAYMENT_API_KEY
        },
        body: JSON.stringify({ phone, amount, packageKey, reference })
      });
      const providerData = await providerRes.json().catch(() => ({}));
      if (!providerRes.ok) {
        return res.status(502).json({ ok: false, message: providerData?.message || 'Gateway imekataa ombi.' });
      }
      await fbRequest(`/payments/${reference}`, 'PUT', { phone, packageKey, amount, status: 'PENDING', createdAt: Date.now() });
      return res.json({ ok: true, reference, message: 'Ombi la malipo limetumwa kwenye simu yako.' });
    }

    await fbRequest(`/payments/${reference}`, 'PUT', { phone, packageKey, amount, status: 'PENDING_CONFIG', createdAt: Date.now() });
    return res.json({ ok: true, reference, message: 'Weka PAYMENT_PROVIDER_URL na PAYMENT_API_KEY kwenye Render.' });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message || 'Hitilafu ya server.' });
  }
});

app.post('/api/webhook/payment', async (req, res) => {
  try {
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
    const sig = req.headers['x-webhook-signature'] || req.headers['x-signature'] || '';
    if (!verifyWebhookSignature(rawBody, sig)) {
      return res.status(401).json({ ok: false, message: 'Invalid webhook signature' });
    }

    const payload = JSON.parse(rawBody.toString('utf8') || '{}');
    const status = String(payload.status || payload.payment_status || '').toUpperCase();
    const phone = payload.phone || payload.msisdn || payload.customer_phone;
    const packageKey = payload.packageKey || payload.metadata?.packageKey || 'daily';
    const reference = payload.reference || payload.tx_ref || payload.order_id || `WH-${Date.now()}`;

    await fbRequest(`/payments/${reference}`, 'PATCH', { status: status || 'RECEIVED', updatedAt: Date.now() });

    if (['PAID', 'SUCCESS', 'SUCCEEDED', 'COMPLETED'].includes(status) && phone) {
      const vip = await activateVipForUser(phone, packageKey, reference);
      return res.json({ ok: true, activated: vip });
    }
    return res.json({ ok: true, ignored: true, status });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message || 'Webhook error' });
  }
});

app.listen(PORT, () => console.log(`BONGOTIPS Payment API running on port ${PORT}`));
