export default async (request) => {
  const allowedOrigin = 'https://transcendent-squirrel-257326.netlify.app';
  const origin = request.headers.get('origin') || '';
  if (origin !== allowedOrigin) {
    return new Response('Forbidden origin', { status: 403 });
  }
  if (request.method !== 'GET') {
    return new Response('Method not allowed', { status: 405 });
  }
  const certificate = process.env.QZ_CERTIFICATE;
  if (!certificate) {
    return new Response('QZ_CERTIFICATE is not configured', { status: 500 });
  }
  return new Response(certificate.replace(/\\n/g, '\n'), {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': allowedOrigin,
      'Vary': 'Origin'
    }
  });
};
