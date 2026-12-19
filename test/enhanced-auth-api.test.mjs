import assert from 'node:assert/strict';
import test from 'node:test';
import { ConfigClient } from '../dist/cync/config-client.js';

const log = {
	debug() {},
	info() {},
	warn() {},
	error() {},
};

for (const code of ['', '12345', '1234567', 'abcdef', 'x'.repeat(53)]) {
	test(`API rejects malformed OTP of length ${code.length}`, async t => {
		const fetchMock = t.mock.method(globalThis, 'fetch', async () => {
			assert.fail('Malformed OTP reached the network');
		});

		const client = new ConfigClient(log);

		await assert.rejects(
			client.loginWithTwoFactor('test@example.com', 'test', code),
			/exactly six digits/,
		);

		assert.equal(fetchMock.mock.callCount(), 0);
	});
}

for (const code of ['123456', '012345', ' 012345 ']) {
	test(`API accepts valid OTP with input length ${code.length}`, async t => {
		const fetchMock = t.mock.method(globalThis, 'fetch', async (_, options) => {
			const body = JSON.parse(options.body);

			assert.equal(body.two_factor, code.trim());

			return new globalThis.Response(JSON.stringify({
				access_token: 'mock-access-token',
				user_id: '123',
				refresh_token: 'mock-refresh-token',
				expire_in: 3600,
			}), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			});
		});

		const client = new ConfigClient(log);
		const session = await client.loginWithTwoFactor(
			'test@example.com', 'test', code,
		);

		assert.equal(session.accessToken, 'mock-access-token');
		assert.equal(fetchMock.mock.callCount(), 1);
	});
}

test('Authentication logs do not expose incomplete session credentials', async t => {
	const secret = 'mock-sensitive-access-token';
	const messages = [];

	const logger = {
		debug: (...args) => messages.push(args),
		info: (...args) => messages.push(args),
		warn: (...args) => messages.push(args),
		error: (...args) => messages.push(args),
	};

	t.mock.method(globalThis, 'fetch', async () => {
		return new globalThis.Response(JSON.stringify({
			access_token: secret,
		}), {
			status: 200,
			headers: { 'Content-Type': 'application/json' },
		});
	});

	const client = new ConfigClient(logger);

	await assert.rejects(
		client.loginWithTwoFactor('test@example.com', 'test', '123456'),
		/missing access_token or user_id/,
	);

	assert.equal(JSON.stringify(messages).includes(secret), false);
});

test('Non-JSON authentication errors do not expose response contents', async t => {
	const secret = 'mock-sensitive-response-content';

	t.mock.method(globalThis, 'fetch', async () => {
		return new globalThis.Response(secret, {
			status: 502,
			headers: { 'Content-Type': 'text/plain' },
		});
	});

	const client = new ConfigClient(log);

	await assert.rejects(
		client.loginWithTwoFactor('test@example.com', 'test', '123456'),
		error => {
			assert.match(error.message, /non-JSON/);
			assert.equal(error.message.includes(secret), false);
			return true;
		},
	);
});

test('Rejected OTP preserves HTTP status without exposing response secrets', async t => {
	const secret = 'mock-sensitive-server-message';

	t.mock.method(globalThis, 'fetch', async () => {
		return new globalThis.Response(JSON.stringify({
			error: {
				code: 4001001,
				msg: secret,
			},
		}), {
			status: 400,
			headers: { 'Content-Type': 'application/json' },
		});
	});

	const client = new ConfigClient(log);

	await assert.rejects(
		client.loginWithTwoFactor('test@example.com', 'test', '123456'),
		error => {
			assert.equal(error.status, 400);
			assert.equal(error.code, 4001001);
			assert.equal(error.message.includes(secret), false);
			return true;
		},
	);
});

for (const method of ['getCloudConfig', 'getDeviceProperties']) {
	test(`Security: ${method} does not expose sensitive API errors`, async t => {
		const secret = 'mock-private-server-content';
		const messages = [];
		const logger = {
			debug: (...args) => messages.push(args),
			info: (...args) => messages.push(args),
			warn: (...args) => messages.push(args),
			error: (...args) => messages.push(args),
		};

		t.mock.method(globalThis, 'fetch', async () => {
			return new globalThis.Response(JSON.stringify({
				error: {
					code: 5001001,
					msg: secret,
				},
				access_token: secret,
			}), {
				status: 500,
				headers: { 'Content-Type': 'application/json' },
			});
		});

		const client = new ConfigClient(logger);
		client.restoreSession('mock-token', '123');

		await assert.rejects(
			client[method]('123', '456'),
			error => {
				assert.equal(error.status, 500);
				assert.equal(error.code, 5001001);
				assert.equal(JSON.stringify(error).includes(secret), false);
				assert.equal(String(error.message ?? error.msg).includes(secret), false);
				return true;
			},
		);

		assert.equal(JSON.stringify(messages).includes(secret), false);
	});
}

test('Security: HTTP metadata cannot expose sensitive content', async t => {
	const secret = 'mock-sensitive-http-metadata';

	t.mock.method(globalThis, 'fetch', async () => {
		return new globalThis.Response('Invalid response', {
			status: 502,
			statusText: secret,
			headers: { 'Content-Type': `text/plain; marker=${secret}` },
		});
	});

	const client = new ConfigClient(log);

	await assert.rejects(
		client.loginWithTwoFactor('test@example.com', 'test', '123456'),
		error => {
			assert.match(error.message, /502/);
			assert.equal(error.message.includes(secret), false);
			return true;
		},
	);
});

test('Security: refresh rejection preserves recovery metadata', async t => {
	const secret = 'mock-private-refresh-token';

	t.mock.method(globalThis, 'fetch', async () => {
		return new globalThis.Response(JSON.stringify({
			error: {
				code: 4001010,
				msg: 'refresh token error',
			},
			refresh_token: secret,
		}), {
			status: 400,
			headers: { 'Content-Type': 'application/json' },
		});
	});

	const client = new ConfigClient(log);

	await assert.rejects(
		client.refreshAccessToken(secret),
		error => {
			assert.equal(error.status, 400);
			assert.equal(error.code, 4001010);
			assert.equal(error.msg, 'refresh token error');
			assert.equal(JSON.stringify(error).includes(secret), false);
			return true;
		},
	);
});

test('Security: device properties requests include a timeout signal', async t => {
	const fetchMock = t.mock.method(globalThis, 'fetch', async (_, options) => {
		assert.ok(options.signal instanceof globalThis.AbortSignal);
		assert.equal(options.signal.aborted, false);

		return new globalThis.Response('{}', {
			status: 200,
			headers: { 'Content-Type': 'application/json' },
		});
	});

	const client = new ConfigClient(log);
	client.restoreSession('mock-token', '123');

	await client.getDeviceProperties('123', '456');

	assert.equal(fetchMock.mock.callCount(), 1);
});
