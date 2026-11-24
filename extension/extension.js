import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

const BUS_NAME = 'io.github.nex_s.kerntun';
const BUS_PATH = '/io/github/nex_s/kerntun';

const KerntunToggle = GObject.registerClass({
    GTypeName: 'KerntunToggle',
}, class KerntunToggle extends QuickMenuToggle {
    _init(icons, panelIcon) {
        super._init({
            title: 'Kerntun',
            subtitle: '正在连接控制服务…',
            gicon: icons.smart,
            toggleMode: true,
            menuEnabled: true,
        });
        this.menu.setHeader(icons.smart, 'Kerntun', '系统隧道');

        this._icons = icons;
        this._panelIcon = panelIcon;
        this._cancellable = new Gio.Cancellable();
        this._proxy = null;

        this._smartItem = new PopupMenu.PopupMenuItem('智能模式');
        this._globalItem = new PopupMenu.PopupMenuItem('全局模式');
        this.menu.addMenuItem(this._smartItem);
        this.menu.addMenuItem(this._globalItem);
        this._smartItem.connect('activate', () => this._setMode('smart'));
        this._globalItem.connect('activate', () => this._setMode('global'));
        this.connect('clicked', () => this._setEnabled(this.checked));

        this._initProxy();
    }

    async _initProxy() {
        try {
            const proxy = await Gio.DBusProxy.new(
                Gio.DBus.system,
                Gio.DBusProxyFlags.NONE,
                null,
                BUS_NAME,
                BUS_PATH,
                BUS_NAME,
                this._cancellable
            );
            if (this._cancellable.is_cancelled())
                return;
            this._proxy = proxy;
            this._proxy.connectObject(
                'g-properties-changed', () => this._sync(),
                'notify::g-name-owner', () => this._sync(),
                this
            );
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, 'Kerntun: cannot connect to the control service');
        }
        this._sync();
    }

    _property(name) {
        return this._proxy?.get_cached_property(name)?.deepUnpack() ?? null;
    }

    _controllable() {
        if (!this._proxy?.g_name_owner)
            return false;
        return ['on', 'off', 'error'].includes(this._property('State'));
    }

    _sync() {
        if (this._cancellable.is_cancelled())
            return;
        const state = this._property('State');
        const mode = this._property('Mode');
        const lastError = this._property('LastError');
        const modeName = mode === 'global' ? '全局模式' : '智能模式';
        const subtitles = {
            on: `已连接 · ${modeName}`,
            off: `已停止 · ${modeName}`,
            starting: '正在启动…',
            stopping: '正在停止…',
            error: lastError ? `失败：${lastError}` : '运行失败',
        };
        this.checked = state === 'on';
        // Hollow: smart. Filled: global. Dimmed: off or in transition.
        this.gicon = this._panelIcon.gicon = this._icons[mode] ?? this._icons.smart;
        this._panelIcon.opacity = state === 'on' || state === 'error' ? 255 : 110;
        this.subtitle = this._proxy?.g_name_owner
            ? (subtitles[state] ?? '状态未知')
            : '控制服务不可用';
        this.reactive = this._controllable();
        this._smartItem.setOrnament(mode === 'smart' ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
        this._globalItem.setOrnament(mode === 'global' ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
        const canSetMode = this._controllable() && ['on', 'off'].includes(state);
        this._smartItem.setSensitive(canSetMode && mode !== 'smart');
        this._globalItem.setSensitive(canSetMode && mode !== 'global');
    }

    async _setEnabled(enabled) {
        if (!this._controllable()) {
            this._sync();
            return;
        }
        try {
            await this._proxy.call(
                'SetEnabled',
                new GLib.Variant('(b)', [enabled]),
                Gio.DBusCallFlags.NONE,
                -1,
                this._cancellable
            );
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, 'Kerntun: SetEnabled failed');
        }
        this._sync();
    }

    async _setMode(mode) {
        if (!this._controllable())
            return;
        try {
            await this._proxy.call(
                'SetMode',
                new GLib.Variant('(s)', [mode]),
                Gio.DBusCallFlags.NONE,
                -1,
                this._cancellable
            );
        } catch (e) {
            if (!this._cancellable.is_cancelled())
                logError(e, 'Kerntun: SetMode failed');
        }
        this.menu.close();
        this._sync();
    }

    destroy() {
        this._cancellable.cancel();
        this._proxy?.disconnectObject(this);
        this._proxy = null;
        super.destroy();
    }
});

export default class KerntunExtension extends Extension {
    enable() {
        const dir = this.dir.resolve_relative_path('icons');
        const icon = name => new Gio.FileIcon({file: dir.get_child(`kerntun-${name}-symbolic.svg`)});
        this._indicator = new SystemIndicator();
        this._toggle = new KerntunToggle({smart: icon('smart'), global: icon('global')}, this._indicator._addIndicator());
        this._indicator.quickSettingsItems.push(this._toggle);
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        this._toggle?.destroy();
        this._indicator?.destroy();
        this._toggle = this._indicator = null;
    }
}
