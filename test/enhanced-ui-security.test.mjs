import assert from 'node:assert/strict';
import test from 'node:test';
import { CyncUiServer } from '../homebridge-ui/server-handlers.js';

function createServer() {
	const server = Object.create(CyncUiServer.prototype);
	server.configClient = {};
	server.tokenStore = {};
	return server;
}

test('UI security: OTP errors do not expose sensitive information', async () => {
	const server = createServer();

	server.configClient.sendTwoFactorCode = async () => {
		throw new Error('PRIVATE_TEST_SECRET');
	};

	const result = await server.handleRequestOtp({
		email: 'test@example.com',
	});

	assert.equal(result.ok, false);
	assert.equal(JSON.stringify(result).includes('PRIVATE_TEST_SECRET'), false);
});

test('UI security: successful OTP request returns success', async () => {
	const server = createServer();

	server.configClient.sendTwoFactorCode = async email => {
		assert.equal(email, 'test@example.com');
	};

	assert.deepEqual(
		await server.handleRequestOtp({ email: ' test@example.com ' }),
		{ ok: true },
	);
});

test('UI security: missing email prevents OTP request', async () => {
	const server = createServer();

	server.configClient.sendTwoFactorCode = async () => {
		assert.fail('Unexpected OTP request');
	};

	assert.deepEqual(
		await server.handleRequestOtp({ email: '' }),
		{ ok: false, error: 'Missing email' },
	);
});

test('UI security: failed sign-out does not report success', async () => {
	const server = createServer();

	server.tokenStore.clear = async () => {
		throw new Error('PRIVATE_TEST_SECRET');
	};

	const result = await server.handleSignOut();

	assert.equal(result.ok, false);
	assert.equal(JSON.stringify(result).includes('PRIVATE_TEST_SECRET'), false);
});

test('UI security: successful sign-out returns success', async () => {
	const server = createServer();
	let cleared = false;

	server.tokenStore.clear = async () => {
		cleared = true;
	};

	assert.deepEqual(await server.handleSignOut(), { ok: true });
	assert.equal(cleared, true);
});

test('UI security: session status exposes no credentials or account identifier', async () => {
	const server = createServer();

	server.tokenStore.load = async () => ({
		userId: 'PRIVATE_USER',
		accessToken: 'PRIVATE_ACCESS',
		refreshToken: 'PRIVATE_REFRESH',
		refreshRejected: true,
		expiresAt: 123456789,
	});

	assert.deepEqual(await server.handleStatus(), {
		ok: true,
		hasToken: true,
		reauthenticationRequired: true,
		expiresAt: 123456789,
	});
});

test('UI security: session read failures are sanitized', async () => {
	const server = createServer();

	server.tokenStore.load = async () => {
		throw new Error('PRIVATE_TEST_SECRET');
	};

	const result = await server.handleStatus();

	assert.equal(result.ok, false);
	assert.equal(JSON.stringify(result).includes('PRIVATE_TEST_SECRET'), false);
});

test('UI security: missing session reports signed-out status', async () => {
	const server = createServer();

	server.tokenStore.load = async () => null;

	assert.deepEqual(await server.handleStatus(), {
		ok: true,
		hasToken: false,
	});
});
