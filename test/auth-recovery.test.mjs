import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CyncTokenStore } from '../dist/cync/token-store.js';
import { CyncClient } from '../dist/cync/cync-client.js';
import { CyncAppPlatform } from '../dist/platform.js';

const log = { debug() {}, info() {}, warn() {}, error() {} };
const token = { userId: '123', accessToken: 'old', refreshToken: 'refresh-old', expiresAt: 1 };
async function storage(t) {
	const directory = await mkdtemp(join(tmpdir(), 'cync-auth-'));
	t.after(() => rm(directory, { recursive: true, force: true }));
	const store = new CyncTokenStore(directory);
	await store.save(token);
	return { directory, store };
}

test('UI and runtime share rotated credentials even with stale in-memory tokens', async t => {
	const { directory, store } = await storage(t);
	const other = new CyncTokenStore(directory);
	let calls = 0;
	const exchange = async value => {
		assert.equal(value, token.refreshToken);
		calls++;
		return { accessToken: 'new', refreshToken: 'refresh-new', expiresAt: Date.now() + 100_000 };
	};
	const results = await Promise.all([store.refresh(token, exchange), other.refresh(token, exchange)]);
	assert.equal(calls, 1);
	assert.deepEqual(results[0], results[1]);
	await other.refresh(token, exchange);
	assert.equal(calls, 1);
	assert.deepEqual(await store.load(), results[0]);
});

test('temporary startup refresh failure preserves credentials and permits recovery', async t => {
	const { directory, store } = await storage(t);
	let fail = true;
	const config = {
		refreshAccessToken: async () => {
			if (fail) {
				throw new TypeError('fetch failed');
			}
			return { accessToken: 'new', expiresAt: Date.now() + 100_000 };
		},
		restoreSession() {},
	};
	const client = new CyncClient(config, {}, { username: 'test', password: 'test' }, directory, log);
	assert.equal(await client.ensureLoggedIn(), false);
	assert.equal(client.loginRetryNeeded, true);
	assert.equal((await store.load()).accessToken, token.accessToken);
	assert.equal((await store.load()).refreshToken, token.refreshToken);
	fail = false;
	assert.equal(await client.ensureLoggedIn(), true);
	assert.equal(client.loginRetryNeeded, false);
	assert.equal((await store.load()).accessToken, 'new');
});

test('rejected refresh requests fresh 2FA without reusing configured OTP or scheduling retry', async t => {
	const { directory, store } = await storage(t);
	let otpRequests = 0;
	const client = new CyncClient({
		refreshAccessToken: async () => {
			throw { code: 4001010, status: 400, msg: 'refresh token error' }; 
		},
		sendTwoFactorCode: async () => {
			otpRequests++; 
		},
	}, {}, { username: 'test', password: 'test', twoFactor: 'stale' }, directory, log);
	assert.equal(await client.ensureLoggedIn(), false);
	assert.equal(otpRequests, 1);
	assert.equal(client.loginRetryNeeded, false);
	assert.equal(await store.load(), null);
});

function platform() {
	const events = new Map();
	const api = { hap: { Service: { AccessoryInformation: { UUID: 'info' } },
		Perms: { PAIRED_WRITE: 'pw' }, HAPStatus: { SERVICE_COMMUNICATION_FAILURE: -70402 },
		HapStatusError: class extends Error {} },
	user: { storagePath: () => '/unused' }, on: (event, fn) => events.set(event, fn) };
	return { instance: new CyncAppPlatform(log, { username: 'test', password: 'test' }, api), events };
}

test('cached accessories reject reads and writes before cloud initialization', () => {
	const { instance } = platform();
	const characteristic = { props: { perms: ['pr', 'pw'] }, value: true,
		onGet(fn) {
			this.get = fn; return this; 
		}, onSet(fn) {
			this.set = fn; return this; 
		},
		updateValue(error) {
			this.error = error; 
		} };
	instance.configureAccessory({ displayName: 'cached light', services: [{ UUID: 'light', characteristics: [characteristic] }] });
	assert.throws(() => characteristic.get(), /-70402/);
	assert.throws(() => characteristic.set(false), /-70402/);
	assert.match(characteristic.error.message, /-70402/);
});

test('temporary initialization failure retries and shutdown cancels pending retry', async t => {
	t.mock.timers.enable({ apis: ['setTimeout'] });
	const { instance, events } = platform();
	let attempts = 0;
	instance.client.ensureLoggedIn = async () => {
		attempts++;
		instance.client.loginRetryNeeded = true;
		return false;
	};
	await instance.loadCync();
	assert.equal(attempts, 1);
	t.mock.timers.tick(30_000);
	await Promise.resolve();
	assert.equal(attempts, 2);
	events.get('shutdown')();
	t.mock.timers.tick(60_000);
	assert.equal(attempts, 2);
});

test('UI remembers rejection without retrying the rejected token or losing the reauth signal', async t => {
	const { store } = await storage(t);
	let calls = 0;
	const exchange = async () => {
		calls++;
		throw { code: 4001010 };
	};
	await assert.rejects(store.refresh(token, exchange, false), error => error.code === 4001010);
	assert.equal((await store.load()).refreshRejected, true);
	await assert.rejects(store.refresh(await store.load(), exchange, false), error => error.code === 4001010);
	assert.equal(calls, 1);
	await assert.rejects(store.refresh(await store.load(), exchange), error => error.code === 4001010);
	assert.equal(await store.load(), null);
});

test('cloud startup failure retries, while a rejected login does not loop OTP attempts', async t => {
	t.mock.timers.enable({ apis: ['setTimeout'] });
	const { instance, events } = platform();
	instance.client.ensureLoggedIn = async () => true;
	instance.client.loadConfiguration = async () => {
		throw new TypeError('fetch failed'); 
	};
	await instance.loadCync();
	assert.ok(instance.startupRetryTimer);
	events.get('shutdown')();
	const second = platform().instance;
	second.client.ensureLoggedIn = async () => {
		throw { status: 400, msg: 'Invalid code' }; 
	};
	await second.loadCync();
	assert.equal(second.startupRetryTimer, null);
});

// Cync Enhanced: reject malformed OTPs without network requests or secret logging.
for (const code of ['12345', '1234567', 'abcdef', 'x'.repeat(53)]) {
	test(`Enhanced authentication rejects malformed OTP of length ${code.length}`, async t => {
		const directory = await mkdtemp(join(tmpdir(), 'cync-enhanced-auth-'));
		t.after(() => rm(directory, { recursive: true, force: true }));

		const messages = [];
		const logger = {
			debug: (...args) => messages.push(args),
			info: (...args) => messages.push(args),
			warn: (...args) => messages.push(args),
			error: (...args) => messages.push(args),
		};

		const client = new CyncClient({
			sendTwoFactorCode: async () => assert.fail('Unexpected OTP request'),
			loginWithTwoFactor: async () => assert.fail('Invalid OTP reached API'),
		}, {}, {
			username: 'test',
			password: 'test',
			twoFactor: code,
		}, directory, logger);

		assert.equal(await client.ensureLoggedIn(), false);
		assert.equal(client.loginRetryNeeded, false);
		assert.equal(JSON.stringify(messages).includes(code), false);
	});
}

test('Enhanced authentication preserves a valid session despite malformed OTP', async t => {
	const { directory, store } = await storage(t);

	await store.save({
		...token,
		expiresAt: Date.now() + 3_600_000,
	});

	const client = new CyncClient({
		restoreSession() {},
		sendTwoFactorCode: async () => assert.fail('Unexpected OTP request'),
		loginWithTwoFactor: async () => assert.fail('Unexpected login'),
		refreshAccessToken: async () => assert.fail('Unexpected refresh'),
	}, {}, {
		username: 'test',
		password: 'test',
		twoFactor: 'invalid-code',
	}, directory, log);

	assert.equal(await client.ensureLoggedIn(), true);
	assert.equal(client.loginRetryNeeded, false);
	assert.equal((await store.load()).accessToken, token.accessToken);
});

for (const scenario of [
	{ name: 'Bedroom Strip ', expected: 'Bedroom Strip' },
	{ name: ' Kitchen Light', expected: 'Kitchen Light' },
	{ name: '  Living Room  ', expected: 'Living Room' },
	{ name: '   ', expected: 'Cync Device 123' },
	{ name: '', expected: 'Cync Device 123' },
	{ name: 'Bedroom Light', expected: 'Bedroom Light' },
	{ name: ' ', displayName: ' Desk Lamp ', expected: 'Desk Lamp' },
]) {
	test(`Enhanced accessory naming: ${JSON.stringify(scenario.name)}`, () => {
		const { instance } = platform();

		instance.api.hap.uuid = {
			generate: seed => seed,
		};

		const resolved = instance.resolvePlatformDevice(
			{ id: 'mesh1' },
			{
				id: '123',
				name: scenario.name,
				displayName: scenario.displayName,
			},
		);

		assert.equal(resolved.deviceName, scenario.expected);
		assert.equal(resolved.deviceId, '123');
		assert.equal(resolved.uuidSeed, 'cync-mesh1-123');
		assert.equal(resolved.uuid, 'cync-mesh1-123');
	});
}

test('Enhanced cached naming preserves accessory and service identity', () => {
	const { instance } = platform();
	const Name = { UUID: 'name' };
	instance.api.hap.Characteristic = { Name };

	let updates = 0;
	let renames = 0;

	const characteristic = { value: 'Bedroom Strip ' };
	const service = {
		displayName: 'Bedroom Strip ',
		UUID: 'light-service',
		subtype: 'original-subtype',
		testCharacteristic: () => true,
		getCharacteristic: () => characteristic,
		updateCharacteristic: (_, value) => {
			characteristic.value = value;
		},
	};

	const accessory = {
		displayName: 'Bedroom Strip ',
		UUID: 'original-accessory',
		services: [service],
		context: { brightness: 45 },
		updateDisplayName(name) {
			renames++;
			this.displayName = name;
		},
	};

	instance.api.updatePlatformAccessories = accessories => {
		updates++;
		assert.equal(accessories[0], accessory);
	};

	instance.normalizeCachedAccessoryNames(accessory, 'Bedroom Strip');

	assert.equal(accessory.displayName, 'Bedroom Strip');
	assert.equal(service.displayName, 'Bedroom Strip');
	assert.equal(characteristic.value, 'Bedroom Strip');
	assert.equal(accessory.UUID, 'original-accessory');
	assert.equal(service.UUID, 'light-service');
	assert.equal(service.subtype, 'original-subtype');
	assert.equal(accessory.context.brightness, 45);
	assert.equal(renames, 1);
	assert.equal(updates, 1);

	instance.normalizeCachedAccessoryNames(accessory, 'Bedroom Strip');
	assert.equal(updates, 1);
});

test('Enhanced cached naming supports older Homebridge versions', () => {
	const { instance } = platform();
	let updates = 0;

	instance.api.updatePlatformAccessories = () => updates++;

	const accessory = {
		displayName: ' Custom Light ',
		UUID: 'original',
		services: [],
	};

	instance.normalizeCachedAccessoryNames(accessory, 'Cloud Light');

	assert.equal(accessory.displayName, 'Custom Light');
	assert.equal(accessory.UUID, 'original');
	assert.equal(updates, 1);
});

test('Enhanced cached naming leaves valid custom names unchanged', () => {
	const { instance } = platform();

	instance.api.updatePlatformAccessories = () => {
		assert.fail('Unnecessary cache update');
	};

	const accessory = {
		displayName: 'My Custom Light',
		UUID: 'original',
		services: [],
	};

	instance.normalizeCachedAccessoryNames(accessory, 'Cloud Light');

	assert.equal(accessory.displayName, 'My Custom Light');
});
