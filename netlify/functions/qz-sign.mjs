import { createSign } from 'node:crypto';

export default async (request) => {
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405 });
  const privateKey = process.env.QZ_PRIVATE_KEY;
  if (!privateKey) return new Response('QZ_PRIVATE_KEY is not configured', { status: 500 });
  const message = await request.text();
  if (!message) return new Response('Empty signing request', { status: 400 });
  try {
    const signer = createSign('RSA-SHA512');
    signer.update(message, 'utf8');
    signer.end();
    const signature = signer.sign(privateKey.replace(/\\n/g, '\n'), 'base64');
    return new Response(signature, {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
    });
  } catch (error) {
    return new Response('Signing failed: ' + error.message, { status: 500 });
  }
};
