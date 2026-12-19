import process from 'node:process';
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CyncClient } from '../dist/cync/cync-client.js';
import { CyncTokenStore } from '../dist/cync/token-store.js';

const log = {
	debug() {},
	info() {},
	warn() {},
	error() {},
};

function createClient() {
	return new CyncClient(
		{},
		{},
		{ username: 'test', password: 'test' },
		'/unused',
		log,
	);
}

test('Security: arbitrary API messages are not exposed', () => {
	const client = createClient();
	const secret = 'mock-private-credential';

	const result = client.formatApiError({
		status: 400,
		code: 4001001,
		msg: secret,
		body: { access_token: secret },
	});

	assert.equal(result.includes(secret), false);
	assert.match(result, /status=400/);
	assert.match(result, /code=4001001/);
});

test('Security: standard Error messages are sanitized', () => {
	const client = createClient();

	assert.equal(
		client.formatApiError(new Error('mock-private-credential')),
		'Cync operation failed.',
	);
});

test('Security: standard Error objects retain numeric metadata', () => {
	const client = createClient();

	const error = Object.assign(new Error('mock-private-credential'), {
		status: 403,
		code: 4031021,
	});

	const result = client.formatApiError(error);

	assert.match(result, /status=403/);
	assert.match(result, /code=4031021/);
	assert.equal(result.includes('mock-private-credential'), false);
});

test('Security: recognized authentication messages remain available', () => {
	const client = createClient();

	assert.match(
		client.formatApiError({
			status: 400,
			code: 4001010,
			msg: 'refresh token error',
		}),
		/refresh token error/,
	);
});

test('Security: token storage uses private permissions', {
	skip: process.platform === 'win32',
}, async t => {
	const directory = await mkdtemp(join(tmpdir(), 'cync-security-'));

	t.after(() => rm(directory, {
		recursive: true,
		force: true,
	}));

	const store = new CyncTokenStore(directory);

	await store.save({
		userId: '123',
		accessToken: 'mock-access-token',
		refreshToken: 'mock-refresh-token',
	});

	const tokenDirectory = join(directory, 'homebridge-cync-app');
	const tokenFile = join(tokenDirectory, 'cync-tokens.json');

	assert.equal((await stat(tokenDirectory)).mode & 0o777, 0o700);
	assert.equal((await stat(tokenFile)).mode & 0o777, 0o600);
});
