import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import test from 'node:test';
import { TcpClient } from '../dist/cync/tcp-client.js';

for (const [length, index, on, type, valid] of [
	[48, 53, true, 0x73, true],
	[48, 53, false, 0x83, true],
	[47, 53, true, 0x73, false],
	[72, 54, true, 0x73, false],
]) {
	test('Mesh state: ' + [length, index, on, type].join('/'), async t => {
		t.mock.timers.enable({ apis: ['setTimeout'] });
		const client = new TcpClient({ debug() {}, info() {}, warn() {}, error() {} });
		client.switchIdToHomeId = new Map([[123, 'home']]);
		client.homeDevices = { home: [] };
		client.homeDevices.home[53] = 'strip';
		const updates = [];
		client.onLanDeviceUpdate(update => updates.push([update.deviceId, update.on, update.brightnessPct]));
		const frame = Buffer.alloc(length);
		frame.writeUInt32BE(123, 0);
		frame[7] = 0x7e;
		frame[13] = 0x52;
		frame[22] = index;
		frame[30] = Number(on);
		frame[34] = 42;
		frame[length - 1] = 0x7e;
		const pending = client.waitForMeshStateResponse('home');
		client.handleIncomingFrame(frame, type);
		t.mock.timers.tick(3000);
		assert.equal(await pending, valid);
		assert.deepEqual(updates, valid ? [['strip', on, on ? 42 : 0]] : []);
	});
}
