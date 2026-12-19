import net from 'node:net';
import assert from 'node:assert/strict';
import test from 'node:test';
import tls from 'node:tls';
import { execFile, execFileSync } from 'node:child_process';
import process from 'node:process';
import { promisify } from 'node:util';
import { URL } from 'node:url';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TcpClient } from '../dist/cync/tcp-client.js';

const log = {
	debug() {},
	info() {},
	warn() {},
	error() {},
};

async function createTestServer(t) {
	const dir = mkdtempSync(join(tmpdir(), 'cync-tls-test-'));

	t.after(() => {
		rmSync(dir, { recursive: true, force: true });
	});

	const key = join(dir, 'key.pem');
	const cert = join(dir, 'cert.pem');

	execFileSync('openssl', [
		'req', '-x509',
		'-newkey', 'rsa:2048',
		'-nodes',
		'-keyout', key,
		'-out', cert,
		'-days', '1',
		'-subj', '/CN=localhost',
		'-addext', 'subjectAltName=DNS:localhost',
	], { stdio: 'ignore' });

	const server = tls.createServer({
		key: readFileSync(key),
		cert: readFileSync(cert),
		minVersion: 'TLSv1.2',
	});

	const sockets = new Set();

	server.on('connection', socket => {
		sockets.add(socket);
		socket.once('close', () => sockets.delete(socket));
	});

	t.after(async () => {
		for (const socket of sockets) {
			socket.destroy();
		}
		await new Promise(resolve => server.close(resolve));
	});

	await new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(0, '127.0.0.1', resolve);
	});

	return { port: server.address().port, cert };
}

test('TLS integration: strict verification rejects self-signed certificates', async t => {
	const { port } = await createTestServer(t);
	const client = new TcpClient(log);

	await assert.rejects(
		client.openTlsSocket('localhost', port, true),
		error => {
			assert.equal(error.code, 'DEPTH_ZERO_SELF_SIGNED_CERT');
			return true;
		},
	);
});

test('TLS integration: unverified mode establishes an encrypted connection', async t => {
	const { port } = await createTestServer(t);
	const client = new TcpClient(log, true);

	const socket = await client.openTlsSocket('localhost', port, false);

	try {
		assert.equal(socket.encrypted, true);
		assert.equal(socket.authorized, false);
		assert.ok(['TLSv1.2', 'TLSv1.3'].includes(socket.getProtocol()));
	} finally {
		socket.destroy();
	}
});

test('TLS integration: shutdown cancels a stalled handshake', {
	timeout: 5000,
}, async t => {
	const sockets = new Set();

	const server = net.createServer(socket => {
		sockets.add(socket);
		socket.once('close', () => sockets.delete(socket));
	});

	t.after(async () => {
		for (const socket of sockets) {
			socket.destroy();
		}
		await new Promise(resolve => server.close(resolve));
	});

	await new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(0, '127.0.0.1', resolve);
	});

	const client = new TcpClient(log);
	const pending = client.openTlsSocket(
		'localhost',
		server.address().port,
		true,
	);

	const rejected = assert.rejects(pending);

	assert.ok(client.pendingTlsSocket);

	await client.disconnect();
	await rejected;

	assert.equal(client.pendingTlsSocket, null);
	assert.equal(client.socket, null);
});

test('TLS integration: stalled handshake enforces timeout', {
	timeout: 20000,
}, async t => {
	const sockets = new Set();

	const server = net.createServer(socket => {
		sockets.add(socket);
		socket.once('close', () => sockets.delete(socket));
	});

	t.after(async () => {
		for (const socket of sockets) {
			socket.destroy();
		}
		await new Promise(resolve => server.close(resolve));
	});

	await new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(0, '127.0.0.1', resolve);
	});

	const client = new TcpClient(log);

	await assert.rejects(
		client.openTlsSocket('localhost', server.address().port, true),
		/TLS handshake timed out/,
	);

	assert.equal(client.pendingTlsSocket, null);
	assert.equal(client.socket, null);
});

test('TLS integration: strict verification accepts a trusted matching certificate', {
	timeout: 10000,
}, async t => {
	const { port, cert } = await createTestServer(t);
	const run = promisify(execFile);
	const moduleUrl = new URL(
		'../dist/cync/tcp-client.js',
		import.meta.url,
	).href;

	const script = `
		import assert from 'node:assert/strict';
		import { TcpClient } from ${JSON.stringify(moduleUrl)};

		const client = new TcpClient({
			debug() {},
			info() {},
			warn() {},
			error() {},
		});

		const socket = await client.openTlsSocket(
			'localhost',
			${port},
			true,
		);

		try {
			assert.equal(socket.encrypted, true);
			assert.equal(socket.authorized, true);
			assert.ok(['TLSv1.2', 'TLSv1.3'].includes(socket.getProtocol()));
		} finally {
			socket.destroy();
		}
	`;

	await run(process.execPath, [
		'--input-type=module',
		'-e',
		script,
	], {
		env: {
			...process.env,
			NODE_EXTRA_CA_CERTS: cert,
			NODE_TLS_REJECT_UNAUTHORIZED: '1',
		},
		timeout: 8000,
	});
});
