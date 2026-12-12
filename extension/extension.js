import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

Gio._promisify(Gio.DBusConnection, 'new_for_address');
Gio._promisify(Gio.DBusConnection.prototype, 'call');
Gio._promisify(Gio.DBusProxy, 'new');
Gio._promisify(Gio.DBusProxy.prototype, 'call');

const CHOICES = {global: '全局', smart: '智能', off: '关闭'};
const SYSTEMD = 'org.freedesktop.systemd1';
const SERVICE = `${SYSTEMD}.Service`;

function tunnelState(up, client, down, downJob, mode) {
    if (down === 'activating' || downJob)
        return 'stopping';
    if (up === 'active' && client === 'active') {
        if (mode === null)
            return 'confirming';
        return mode === 'global' || mode === 'smart' ? 'on' : 'error';
    }
    if (up === 'active')
        return {reloading: 'reloading', activating: 'starting', deactivating: 'starting'}[client] ?? 'error';
    if (down === 'failed' && up === 'inactive')
        return 'error';
    return {inactive: 'off', activating: 'starting', deactivating: 'stopping'}[up] ?? 'error';
}

const KerntunToggle = GObject.registerClass(
class KerntunToggle extends QuickMenuToggle {
    _init(icons, panelIcon) {
        super._init({title: 'Kerntun', gicon: icons.off, toggleMode: true, menuEnabled: true});
        this.menu.setHeader(icons.global, 'Kerntun', '系统隧道');
        this._icons = icons;
        this._panelIcon = panelIcon;
        this._cancellable = new Gio.Cancellable();
        // Subscribe is per connection. Don't share it with other Shell clients.
        this._connection = Gio.DBusConnection.new_for_address(
            Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, null),
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            null, this._cancellable);

        this._items = {};
        for (const [choice, label] of Object.entries(CHOICES)) {
            const unit = choice === 'off' ? 'kerntun-down.service' : `kerntun-mode@${choice}.service`;
            this._items[choice] = this.menu.addAction(label, () => this._start(unit));
        }
        this.connect('clicked', () => this._start(this.checked ? 'kerntun-up.service' : 'kerntun-down.service'));

        this._watchUnits();
    }

    async _manager(method, params = null) {
        const bus = await this._connection;
        return bus.call(SYSTEMD, '/org/freedesktop/systemd1', `${SYSTEMD}.Manager`,
            method, params, null, Gio.DBusCallFlags.NONE, -1, this._cancellable);
    }

    async _watchUnits() {
        try {
            const bus = await this._connection;
            this._cancellable.connect(() => bus.close(null, null));
            await this._manager('Subscribe');
            this._units = await Promise.all(['up', 'client', 'down'].map(name => Gio.DBusProxy.new(
                bus, Gio.DBusProxyFlags.GET_INVALIDATED_PROPERTIES, null, SYSTEMD,
                `/org/freedesktop/systemd1/unit/kerntun_2d${name}_2eservice`, `${SYSTEMD}.Unit`, this._cancellable)));
            if (this._cancellable.is_cancelled())
                return;
            const [up, client, down] = this._units;
            const id = bus.signal_subscribe(SYSTEMD, 'org.freedesktop.DBus.Properties', 'PropertiesChanged',
                client.g_object_path, SERVICE, Gio.DBusSignalFlags.NONE, (_bus, _sender, _path, _iface, _name, params) => {
                    const [, changed, invalidated] = params.deepUnpack();
                    if ('StatusText' in changed || invalidated.includes('StatusText'))
                        this._confirmMode(client);
                });
            this._cancellable.connect(() => bus.signal_unsubscribe(id));
            for (const unit of [up, down])
                unit.connectObject('g-properties-changed', () => this._sync(), this);
            client.connectObject('g-properties-changed', (_proxy, changed) => {
                if (changed.lookup_value('ActiveState', null))
                    this._confirmMode(client);
            }, this);
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, 'Kerntun: cannot watch systemd');
            return;
        }
        this._confirmMode(this._units[1]);
    }

    async _confirmMode(client) {
        // An invalidated proxy property can still hold the previous mode when ActiveState changes.
        this._read?.cancel();
        this._mode = null;
        this._sync();
        if (client.get_cached_property('ActiveState')?.unpack() !== 'active')
            return;
        const read = this._read = new Gio.Cancellable();
        try {
            const result = await client.call('org.freedesktop.DBus.Properties.Get',
                new GLib.Variant('(ss)', [SERVICE, 'StatusText']), Gio.DBusCallFlags.NONE, -1, read);
            if (read.is_cancelled())
                return;
            this._mode = result.recursiveUnpack()[0];
        } catch (e) {
            if (read.is_cancelled())
                return;
            logError(e, 'Kerntun: cannot read StatusText');
            this._mode = '';
        }
        this._sync();
    }

    _sync() {
        if (!this._units || this._cancellable.is_cancelled())
            return;
        const [up, client, down] = this._units;
        const mode = this._mode;
        const active = unit => unit.get_cached_property('ActiveState')?.unpack();
        const state = tunnelState(active(up), active(client), active(down),
            down.get_cached_property('Job')?.deepUnpack()[0], mode);
        const target = {on: mode, off: 'off', stopping: 'off'}[state];
        const settled = state === 'on' || state === 'off' || state === 'error';
        this.checked = state === 'on';
        this.reactive = settled;
        this.gicon = this._panelIcon.gicon = this._icons[state === 'error' ? 'error' : target ?? 'off'];
        this._panelIcon.opacity = settled ? 255 : 110;
        this.subtitle = {
            on: `已连接 · ${CHOICES[mode]}模式`,
            off: '已关闭',
            starting: '正在启动…',
            reloading: '正在重载…',
            confirming: '正在确认模式…',
            stopping: '正在停止…',
            error: '运行失败',
        }[state];
        for (const [choice, item] of Object.entries(this._items)) {
            item.setOrnament(choice === target ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
            item.setSensitive(settled && choice !== target);
        }
    }

    async _start(unit) {
        try {
            await this._manager('StartUnit', new GLib.Variant('(ss)', [unit, 'replace']));
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, `Kerntun: StartUnit ${unit}`);
        }
        this._sync();
    }

    destroy() {
        this._cancellable.cancel();
        this._read?.cancel();
        super.destroy();
    }
});

export default class KerntunExtension extends Extension {
    enable() {
        const dir = this.dir.resolve_relative_path('icons');
        const icons = {};
        for (const name of ['global', 'smart', 'off', 'error'])
            icons[name] = new Gio.FileIcon({file: dir.get_child(`kerntun-${name}-symbolic.svg`)});
        this._indicator = new SystemIndicator();
        this._toggle = new KerntunToggle(icons, this._indicator._addIndicator());
        this._indicator.quickSettingsItems.push(this._toggle);
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        this._toggle.destroy();
        this._indicator.destroy();
        this._toggle = this._indicator = null;
    }
}
