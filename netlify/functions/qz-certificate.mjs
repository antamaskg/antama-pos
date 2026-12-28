export default async () => {
  const cert = process.env.QZ_CERTIFICATE;
  if (!cert) return new Response('QZ_CERTIFICATE is not configured', { status: 500 });
  return new Response(cert, {
    status: 200,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
  });
};
