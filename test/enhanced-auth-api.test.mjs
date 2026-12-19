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
