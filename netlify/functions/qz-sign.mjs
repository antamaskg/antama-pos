
import { createPrivateKey, createSign } from 'node:crypto';

function decodePrivateKey(raw) {
  let value = String(raw ?? '').trim();
  if (!value) throw new Error('QZ_PRIVATE_KEY is empty');

  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    value = value.slice(1, -1).trim();
  }

  value = value
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\n')
    .trim();

  if (!value.includes('-----BEGIN')) {
    const decoded = Buffer.from(value, 'base64').toString('utf8').trim();
    if (decoded.includes('-----BEGIN')) value = decoded;
  }

  if (value.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----')) {
    throw new Error('QZ_PRIVATE_KEY is encrypted');
  }

  if (value.includes('-----BEGIN')) {
    return createPrivateKey({ key: value, format: 'pem' });
  }

  const der = Buffer.from(value.replace(/\s+/g, ''), 'base64');

  for (const type of ['pkcs8', 'pkcs1']) {
    try {
      return createPrivateKey({ key: der, format: 'der', type });
    } catch {}
  }

  throw new Error('QZ_PRIVATE_KEY format is unsupported');
}

export default async (request) => {
  if (request.method !== 'POST') {
    return new Response('Method not allowed', { status: 405 });
  }

  const rawKey = process.env.QZ_PRIVATE_KEY;

  if (!rawKey) {
    return new Response('QZ_PRIVATE_KEY is not configured', { status: 500 });
  }

  const message = await request.text();

  if (!message) {
    return new Response('Empty signing request', { status: 400 });
  }

  try {
    const privateKey = decodePrivateKey(rawKey);
    return new Response('KEY_TYPE=' + privateKey.asymmetricKeyType, { status: 200 });
    const signer = createSign('RSA-SHA512');

    signer.update(message, 'utf8');
    signer.end();

    const signature = signer.sign(privateKey, 'base64');

    return new Response(signature, {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store'
      }
    });
  } catch (error) {
    return new Response(
      'Signing failed: ' + (error?.message || 'invalid private key'),
      { status: 500 }
    );
  }
};
