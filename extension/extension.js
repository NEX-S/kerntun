import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

const CHOICES = {global: '全局', smart: '智能', off: '关闭'};
const MODE_FILE = '/var/lib/kerntun/mode';
const UP = 'kerntun-up.service';
// kerntun-up.service and kerntun-client.service
const UNITS = ['kerntun_2dup_2eservice', 'kerntun_2dclient_2eservice'];

// The tunnel's state from the ActiveState of the two units. The client only counts while
// kerntun-up is active: a failure it left behind is cleared by its next start.
function tunnelState(up, client) {
    if (up === 'active')
        return {active: 'on', reloading: 'on', activating: 'starting', deactivating: 'starting'}[client] ?? 'error';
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
        this._units = [];

        this._items = {};
        for (const [choice, label] of Object.entries(CHOICES)) {
            this._items[choice] = new PopupMenu.PopupMenuItem(label);
            // kerntun-mode@ writes the mode, then pulls in kerntun-up.
            this._items[choice].connect('activate', () => choice === 'off'
                ? this._off() : this._systemd('StartUnit', `kerntun-mode@${choice}.service`, 'replace'));
            this.menu.addMenuItem(this._items[choice]);
        }
        this.connect('clicked', () => this.checked ? this._systemd('StartUnit', UP, 'replace') : this._off());

        this._modeFile = Gio.File.new_for_path(MODE_FILE);
        this._modeMonitor = this._modeFile.monitor_file(Gio.FileMonitorFlags.NONE, null);
        this._modeMonitor.connect('changed', () => this._sync());
        this._watchUnits();
    }

    async _watchUnits() {
        try {
            this._units = await Promise.all(UNITS.map(unit => Gio.DBusProxy.new(
                Gio.DBus.system, Gio.DBusProxyFlags.NONE, null, 'org.freedesktop.systemd1',
                `/org/freedesktop/systemd1/unit/${unit}`, 'org.freedesktop.systemd1.Unit', this._cancellable)));
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, 'Kerntun: cannot watch systemd');
            return;
        }
        for (const unit of this._units)
            unit.connectObject('g-properties-changed', () => this._sync(), this);
        this._sync();
    }

    _sync() {
        if (this._units.length === 0 || this._cancellable.is_cancelled())
            return;
        const state = tunnelState(...this._units.map(u => u.get_cached_property('ActiveState')?.unpack()));
        const mode = new TextDecoder().decode(this._modeFile.load_contents(null)[1]).trim();
        // What the tunnel is or is heading for; nothing after a failure.
        const target = {on: mode, starting: mode, off: 'off', stopping: 'off'}[state];
        const settled = state !== 'starting' && state !== 'stopping';
        this.checked = state === 'on';
        this.reactive = settled;
        this.gicon = this._panelIcon.gicon = this._icons[target ?? 'error'];
        this._panelIcon.opacity = settled ? 255 : 110;
        this.subtitle = {
            on: `已连接 · ${CHOICES[mode]}模式`,
            off: '已关闭',
            starting: '正在启动…',
            stopping: '正在停止…',
            error: '运行失败',
        }[state];
        for (const [choice, item] of Object.entries(this._items)) {
            item.setOrnament(choice === target ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
            item.setSensitive(settled && choice !== target);
        }
    }

    // Stopping leaves a failed start failed; resetting it shows off again.
    _off() {
        this._systemd('StopUnit', UP, 'replace');
        this._systemd('ResetFailedUnit', UP);
    }

    async _systemd(method, ...args) {
        try {
            await Gio.DBus.system.call('org.freedesktop.systemd1', '/org/freedesktop/systemd1',
                'org.freedesktop.systemd1.Manager', method, new GLib.Variant(`(${'s'.repeat(args.length)})`, args),
                null, Gio.DBusCallFlags.NONE, -1, this._cancellable);
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, `Kerntun: ${method} ${args[0]}`);
        }
        this._sync();
    }

    destroy() {
        this._cancellable.cancel();
        this._modeMonitor.cancel();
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
