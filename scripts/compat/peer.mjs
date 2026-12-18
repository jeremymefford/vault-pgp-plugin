import { readFileSync as read, writeFileSync as write } from 'node:fs';
import { strict as assert } from 'node:assert';
import * as pgp from './package/dist/node/openpgp.mjs';

const bytes = Buffer.from('OpenPGP exchange\n');
const message = await pgp.createMessage({ binary: bytes });
const peer = await pgp.readKey({ binaryKey: read('go.pub') });
const signature = await pgp.readSignature({ binarySignature: read('go.sig') });
const { signatures } = await pgp.verify({ message, signature, verificationKeys: peer });
assert.equal(signatures.length, 1);
assert.equal(await signatures[0].verified, true);

const options = process.argv[2] === 'gnupg' ?
    { type: 'ecc', curve: 'curve25519Legacy' } : { type: 'rsa', rsaBits: 3072 };
const { privateKey, publicKey } = await pgp.generateKey({
    ...options, userIDs: [{ name: 'JS', email: 'js@example.test' }], format: 'object'
});
write('peer.pub', publicKey.write());
write('peer.sig', await pgp.sign({ message, signingKeys: privateKey, detached: true, format: 'binary' }));
write('peer.pgp', await pgp.encrypt({ message, encryptionKeys: peer, format: 'binary' }));
console.log('ready');
for await (const chunk of process.stdin) assert.fail('expected EOF');
const encrypted = await pgp.readMessage({ binaryMessage: read('go.pgp') });
const result = await pgp.decrypt({ message: encrypted, decryptionKeys: privateKey, format: 'binary' });
assert.deepEqual(Buffer.from(result.data), bytes);
