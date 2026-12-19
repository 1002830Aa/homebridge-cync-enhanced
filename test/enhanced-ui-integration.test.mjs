import assert from 'node:assert/strict';
import test from 'node:test';
import process from 'node:process';
import { fork } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';

test('UI integration: IPC startup and signed-out status', {
	timeout: 10000,
}, async t => {
	const storage = mkdtempSync(join(tmpdir(), 'cync-ui-test-'));

	const child = fork('homebridge-ui/server.js', [], {
		env: {
			...process.env,
			HOMEBRIDGE_STORAGE_PATH: storage,
			HOMEBRIDGE_CONFIG_PATH: join(storage, 'config.json'),
			HOMEBRIDGE_UI_VERSION: '5.30.2',
		},
		stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
	});

	t.after(async () => {
		if (child.exitCode === null && child.signalCode === null) {
			const exited = once(child, 'exit');
			child.kill('SIGTERM');
			await exited;
		}
		rmSync(storage, { recursive: true, force: true });
	});

	const [ready] = await once(child, 'message');

	assert.equal(ready.action, 'ready');
	assert.equal(ready.payload.server, true);

	const pending = once(child, 'message');

	child.send({
		action: 'request',
		path: '/status',
		requestId: 'status-test',
		body: {},
	});

	const [response] = await pending;

	assert.equal(response.action, 'response');
	assert.equal(response.payload.requestId, 'status-test');
	assert.equal(response.payload.success, true);
	assert.deepEqual(response.payload.data, {
		ok: true,
		hasToken: false,
	});
});
