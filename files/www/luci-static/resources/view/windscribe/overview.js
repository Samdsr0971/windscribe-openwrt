'use strict';
'require view';
'require rpc';
'require ui';
'require dom';

var callStatus = rpc.declare({ object: 'windscribe', method: 'status' });
var callLocations = rpc.declare({ object: 'windscribe', method: 'locations' });
var callLogin = rpc.declare({ object: 'windscribe', method: 'login', params: ['username', 'password', 'code2fa'] });
var callConnect = rpc.declare({ object: 'windscribe', method: 'connect', params: ['location', 'city', 'protocol', 'port'] });
var callDisconnect = rpc.declare({ object: 'windscribe', method: 'disconnect' });
var callLogout = rpc.declare({ object: 'windscribe', method: 'logout' });

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch(function() { return {}; }),
			callLocations().catch(function() { return { locations: [] }; })
		]);
	},

	render: function(data) {
		var status = data[0] || {};
		var locations = (data[1] && data[1].locations) || [];

		var locSelect = E('select', { 'class': 'cbi-input-select', 'id': 'ws-location' });
		locations.forEach(function(loc) {
			(loc.groups || []).forEach(function(g) {
				locSelect.appendChild(E('option', {
					'value': loc.name + '|' + g.city
				}, loc.name + ' / ' + g.city + (g.pro ? ' (Pro)' : '')));
			});
		});

		var protoSelect = E('select', { 'class': 'cbi-input-select', 'id': 'ws-protocol' }, [
			E('option', { 'value': 'wireguard' }, 'WireGuard'),
			E('option', { 'value': 'openvpn-udp' }, 'OpenVPN UDP'),
			E('option', { 'value': 'openvpn-tcp' }, 'OpenVPN TCP'),
			E('option', { 'value': 'stealth' }, 'Stealth'),
			E('option', { 'value': 'wstunnel' }, 'WStunnel')
		]);

		var self = this;
		function refresh() { window.location.reload(); }
		function act(promise) {
			promise.then(function(res) {
				ui.addNotification(null, E('p', (res && res.result) || 'done'));
				window.setTimeout(refresh, 1200);
			}).catch(function(err) {
				ui.addNotification(null, E('p', String(err)));
			});
		}

		var accountRow;
		if (status.logged_in) {
			accountRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Account')),
				E('div', { 'class': 'cbi-value-field' }, [
					status.username + (status.premium ? ' (Premium)' : ' (Free)') + ' ',
					E('button', {
						'class': 'btn cbi-button',
						'click': function() { act(callLogout()); }
					}, _('Logout'))
				])
			]);
		} else {
			accountRow = E('div', {}, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Username')),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'class': 'cbi-input-text', 'id': 'ws-user' }))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Password')),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'class': 'cbi-input-password', 'type': 'password', 'id': 'ws-pass' }))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('2FA code (if enabled)')),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'class': 'cbi-input-text', 'id': 'ws-2fa' }))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, ''),
					E('div', { 'class': 'cbi-value-field' },
						E('button', {
							'class': 'btn cbi-button cbi-button-positive',
							'click': function() {
								act(callLogin(
									document.getElementById('ws-user').value,
									document.getElementById('ws-pass').value,
									document.getElementById('ws-2fa').value));
							}
						}, _('Login')))
				])
			]);
		}

		var connText = status.connected && status.connection
			? _('Connected') + ': ' + status.connection.location + ' / ' +
			  status.connection.city + ' (' + status.connection.protocol + ')'
			: _('Disconnected');

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Windscribe')),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Status')),
				E('p', {}, connText),
				accountRow
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Connection')),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Server')),
					E('div', { 'class': 'cbi-value-field' }, locSelect)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Protocol')),
					E('div', { 'class': 'cbi-value-field' }, protoSelect)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Port')),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'class': 'cbi-input-text', 'id': 'ws-port', 'value': '443' }))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, ''),
					E('div', { 'class': 'cbi-value-field' }, [
						E('button', {
							'class': 'btn cbi-button cbi-button-positive',
							'click': function() {
								var parts = document.getElementById('ws-location').value.split('|');
								act(callConnect(parts[0], parts[1],
									document.getElementById('ws-protocol').value,
									document.getElementById('ws-port').value));
							}
						}, _('Connect')),
						' ',
						E('button', {
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() { act(callDisconnect()); }
						}, _('Disconnect'))
					])
				]),
				E('p', { 'class': 'cbi-value-description' },
					_('LAN traffic follows the tunnel default route. IKEv2 is not implemented on OpenWrt.'))
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
