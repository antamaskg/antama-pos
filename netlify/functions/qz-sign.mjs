
import { createPrivateKey, createSign } from 'node:crypto';

function loadPrivateKey(raw) {
  let value = String(raw ?? '').trim();

  if (!value) throw new Error('QZ_PRIVATE_KEY is empty');

  value = value
    .replace(/^["']|["']$/g, '')
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\r\n/g, '\n')
    .trim();

  if (value.includes('BEGIN ENCRYPTED PRIVATE KEY')) {
    throw new Error('The private key is encrypted');
  }

  // First try the complete PEM key.
  try {
    return createPrivateKey({ key: value, format: 'pem' });
  } catch (_) {
    // If PEM decoding fails, try the decoded DER formats below.
  }

  // Extract the Base64 body, whether or not PEM headers are present.
  const body = value
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');

  const der = Buffer.from(body, 'base64');

  if (!der.length) throw new Error('Private key could not be decoded');

  for (const type of ['pkcs8', 'pkcs1', 'sec1']) {
    try {
      return createPrivateKey({
        key: der,
        format: 'der',
        type
      });
    } catch (_) {
      // Try the next supported DER format.
    }
  }

  throw new Error('Unsupported private key format. Check the QZ_PRIVATE_KEY value.');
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
    const privateKey = loadPrivateKey(rawKey);

    if (privateKey.asymmetricKeyType !== 'rsa') {
      throw new Error('QZ signing requires an RSA private key');
    }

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
      'Signing failed: ' + (error?.message || 'Invalid private key'),
      { status: 500 }
    );
  }
};
