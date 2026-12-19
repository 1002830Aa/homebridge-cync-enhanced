import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';

const schema = JSON.parse(
	readFileSync(new URL('../config.schema.json', import.meta.url), 'utf8'),
);

const pattern = new RegExp(schema.schema.properties.twoFactor.pattern);

test('OTP schema accepts an empty verification code', () => {
	assert.equal(pattern.test(''), true);
});

test('OTP schema accepts six-digit verification codes', () => {
	assert.equal(pattern.test('123456'), true);
	assert.equal(pattern.test('012345'), true);
});

test('OTP schema rejects malformed verification codes', () => {
	for (const value of [
		'12345',
		'1234567',
		'abcdef',
		'      ',
		'123 456',
		'-12345',
	]) {
		assert.equal(pattern.test(value), false);
	}
});
