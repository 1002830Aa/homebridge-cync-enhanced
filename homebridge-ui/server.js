import { HomebridgePluginUiServer } from '@homebridge/plugin-ui-utils';
import { CyncUiServer } from './server-handlers.js';

class CyncUiBridge extends HomebridgePluginUiServer {
	constructor() {
		super();

		const server = new CyncUiServer(this.homebridgeStoragePath);

		this.onRequest('/request-otp', server.handleRequestOtp.bind(server));
		this.onRequest('/sign-out', server.handleSignOut.bind(server));
		this.onRequest('/status', server.handleStatus.bind(server));
		this.onRequest('/devices', server.handleDevices.bind(server));

		this.ready();
	}
}

new CyncUiBridge();
