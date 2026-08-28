/**
 * Generates a self-signed TLS certificate for the LOCAL DEV SERVER ITSELF
 * (this is separate from the HTTP Toolkit CA certificate, which is used
 * for MITM interception). This cert just lets your Express server speak
 * HTTPS at all.
 *
 * Run: npm run gen-cert
 */
const fs = require('fs');
const path = require('path');
const selfsigned = require('selfsigned');

const attrs = [{ name: 'commonName', value: 'localhost' }];
const pems = selfsigned.generate(attrs, {
  days: 365,
  keySize: 2048,
  extensions: [
    {
      name: 'subjectAltName',
      altNames: [
        { type: 2, value: 'localhost' },
        { type: 7, ip: '127.0.0.1' },
        // If your LAN IP is static, you can add it here too, e.g.:
        // { type: 7, ip: '192.168.1.50' }
      ],
    },
  ],
});

const certDir = path.join(__dirname, 'certs');
if (!fs.existsSync(certDir)) fs.mkdirSync(certDir);

fs.writeFileSync(path.join(certDir, 'server.key'), pems.private);
fs.writeFileSync(path.join(certDir, 'server.cert'), pems.cert);

console.log('Generated self-signed dev certificate in server/certs/');
console.log('This is for the game server to speak HTTPS locally.');
console.log('It is NOT the HTTP Toolkit CA cert — that is separate (see README).');
