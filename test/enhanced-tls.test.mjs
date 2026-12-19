import assert from 'node:assert/strict';
import test from 'node:test';
import { TcpClient } from '../dist/cync/tcp-client.js';

const log = {
	debug() {},
	info() {},
	warn() {},
	error() {},
};

function connectionError(code) {
	return Object.assign(new Error('Simulated connection failure'), {
		code,
	});
}

test('TLS security: unverified connections are disabled by default', async t => {
	const client = new TcpClient(log);
	const attempts = [];

	t.mock.method(client, 'openTlsSocket', async (host, port, strict) => {
		attempts.push({ host, port, strict });
		throw connectionError('CERT_HAS_EXPIRED');
	});

	await client.establishSocket();

	assert.deepEqual(attempts, [{
		host: 'cm.gelighting.com',
		port: 23779,
		strict: true,
	}]);

	assert.equal(client.socket, null);
});

for (const code of [
	'CERT_HAS_EXPIRED',
	'ERR_TLS_CERT_ALTNAME_INVALID',
	'SELF_SIGNED_CERT_IN_CHAIN',
]) {
	test(`TLS security: explicit compatibility permits ${code}`, async t => {
		const client = new TcpClient(log, true);
		const attempts = [];

		t.mock.method(client, 'openTlsSocket', async (_host, port, strict) => {
			attempts.push({ port, strict });
			throw connectionError(code);
		});

		await client.establishSocket();

		assert.deepEqual(attempts, [
			{ port: 23779, strict: true },
			{ port: 23779, strict: false },
		]);

		assert.equal(client.socket, null);
	});
}

for (const code of [
	'ECONNREFUSED',
	'ECONNRESET',
	'ETIMEDOUT',
	'ENOTFOUND',
]) {
	test(`TLS security: no insecure fallback for ${code}`, async t => {
		const client = new TcpClient(log, true);
		const attempts = [];

		t.mock.method(client, 'openTlsSocket', async (_host, _port, strict) => {
			attempts.push(strict);
			throw connectionError(code);
		});

		await client.establishSocket();

		assert.deepEqual(attempts, [true]);
		assert.equal(client.socket, null);
	});
}

test('TLS security: plaintext connection method is unavailable', () => {
	const client = new TcpClient(log);

	assert.equal(typeof client.openTcpSocket, 'undefined');
});

test('TLS security: shutdown prevents new connections', async t => {
	const client = new TcpClient(log);
	client.shuttingDown = true;

	const open = t.mock.method(client, 'openTlsSocket', async () => {
		throw new Error('Unexpected connection attempt');
	});

	await client.establishSocket();

	assert.equal(open.mock.callCount(), 0);
});

test('TLS security: shutdown prevents unverified fallback', async t => {
	const client = new TcpClient(log, true);

	const open = t.mock.method(client, 'openTlsSocket', async () => {
		client.shuttingDown = true;
		throw connectionError('CERT_HAS_EXPIRED');
	});

	await client.establishSocket();

	assert.equal(open.mock.callCount(), 1);
	assert.equal(client.socket, null);
});

test('TLS security: late connection is destroyed without authentication', async t => {
	const client = new TcpClient(log);

	let destroyed = false;
	let writes = 0;

	const socket = {
		destroyed: false,
		destroy() {
			destroyed = true;
		},
		write() {
			writes++;
		},
	};

	t.mock.method(client, 'openTlsSocket', async () => {
		client.shuttingDown = true;
		return socket;
	});

	await client.establishSocket();

	assert.equal(destroyed, true);
	assert.equal(writes, 0);
	assert.equal(client.socket, null);
});
