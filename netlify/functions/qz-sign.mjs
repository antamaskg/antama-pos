import { createSign } from 'node:crypto';

export default async (request) => {
  const allowedOrigin = 'https://transcendent-squirrel-257326.netlify.app';
  const origin = request.headers.get('origin') || '';
  if (origin !== allowedOrigin) {
    return new Response('Forbidden origin', { status: 403 });
  }
  if (request.method !== 'POST') {
    return new Response('Method not allowed', { status: 405 });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return new Response('Invalid JSON body', { status: 400 });
  }
  if (typeof body?.request !== 'string' || body.request.length === 0 || body.request.length > 100000) {
    return new Response('Invalid signing request', { status: 400 });
  }

  let privateKey = process.env.QZ_PRIVATE_KEY;
  if (!privateKey) {
    return new Response('QZ_PRIVATE_KEY is not configured', { status: 500 });
  }
  privateKey = privateKey.replace(/\\n/g, '\n');

  try {
    const signer = createSign('RSA-SHA512');
    signer.update(body.request, 'utf8');
    signer.end();
    const signature = signer.sign(privateKey, 'base64');
    return new Response(signature, {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': allowedOrigin,
        'Vary': 'Origin'
      }
    });
  } catch (error) {
    return new Response('Signing failed: ' + (error?.message || 'unknown error'), { status: 500 });
  }
};
